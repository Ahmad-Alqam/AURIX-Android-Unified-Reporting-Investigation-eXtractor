"""AURIX raw forensic timeline tests. Windows-safe SQLite cleanup."""
from contextlib import closing
from datetime import datetime
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from timeline.event_eligibility import evaluate, parse_utc
from timeline.event_registry import event_rule
from timeline.timeline_builder import TimelineError, build_timeline, sha256_file


def line(obj):
    return (json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",", ":"))+"\n").encode()


def fixture(base: Path, records):
    root=base/'normalized';root.mkdir()
    f=root/'forensic_records.jsonl'
    with closing(sqlite3.connect(root/'forensic_records.db')) as db, f.open('wb') as output:
        db.execute('''CREATE TABLE forensic_records(record_id TEXT PRIMARY KEY,case_id TEXT NOT NULL,run_id TEXT NOT NULL,
            category TEXT NOT NULL,event_type TEXT NOT NULL,record_type TEXT NOT NULL,timestamp_utc TEXT,
            timestamp_status TEXT NOT NULL,actor TEXT,target TEXT,source_export TEXT NOT NULL,
            source_row INTEGER NOT NULL,jsonl_byte_offset INTEGER NOT NULL)''')
        for n,r in enumerate(records):
            record={"record_id":f"record-{n:04d}","case_id":"CASE-001","run_id":"run-1",
                "category":"sms","event_type":"sms_received","record_type":"event",
                "timestamp_utc":"2022-08-16T22:36:41.710000Z","timestamp_status":"parsed_utc",
                "timestamp_raw":"2022-08-16 22:36:41.710000+00:00","timestamp_field":"Date",
                "source_export":"SMS Messages.tsv","source_row":n+1,
                "source_export_sha256":"a"*64,"mapping":"explicit","raw_data":{"Body":"private"}}
            record.update(r)
            pos=output.tell();output.write(line(record))
            db.execute('INSERT INTO forensic_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',(
                record['record_id'],record['case_id'],record['run_id'],record['category'],record['event_type'],
                record['record_type'],record['timestamp_utc'],record['timestamp_status'],None,None,
                record['source_export'],record['source_row'],pos))
        db.commit()
    sig=sha256_file(f)
    (root/'normalization_summary.json').write_text(json.dumps({"case_id":"CASE-001","run_id":"run-1","records_normalized":len(records),"forensic_records_jsonl_sha256":sig}),encoding='utf8')
    (root/'provenance_manifest.json').write_text(json.dumps({"case_id":"CASE-001","run_id":"run-1","forensic_records_jsonl_sha256":sig}),encoding='utf8')
    return root


class TestRules(unittest.TestCase):
    def test_allowlisted_fields(self):
        self.assertIsNotNone(event_rule('sms','sms_received','SMS Messages.tsv','Date'))
        self.assertIsNone(event_rule('sms','sms_received','SMS Messages.tsv','Date Sent'))

    def test_unknown_export_cannot_pass(self):
        self.assertIsNone(event_rule('sms','sms_received','Different.tsv','Date'))

    def test_not_just_time(self):
        base={"record_type":"observation","timestamp_status":"parsed_utc","timestamp_utc":"2022-01-01T00:00:00Z","category":"sms","event_type":"sms_received","source_export":"SMS Messages.tsv"}
        self.assertEqual(evaluate(base,'Date')[0],"not_event")

    def test_no_naive_time(self):
        with self.assertRaises(ValueError):parse_utc('2022-08-16T22:36:41')

    def test_only_explicit_z(self):
        self.assertEqual(parse_utc('2022-08-16T22:36:41Z').year,2022)
        with self.assertRaises(ValueError):parse_utc('2022-08-16T22:36:41+03:00')


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.base=Path(self.temp.name)

    def test_select_and_preserve(self):
        source=fixture(self.base,[{},
            {"record_id":"obs","record_type":"observation","category":"device_info","event_type":"system_property","source_export":"OS Version.tsv"},
            {"record_id":"app","category":"app_usage","event_type":"app_usage_event","source_export":"Usage Stats.tsv","timestamp_field":"Timestamp / Last Time Active"},
            {"record_id":"other","category":"other","event_type":"artifact_observation","record_type":"observation","mapping":"generic"},
            {"record_id":"uncertain","timestamp_status":"unknown_timezone","timestamp_utc":None},
            {"record_id":"wrongfield","timestamp_field":"Date Sent"},
        ])
        before=sha256_file(source/'forensic_records.jsonl')
        result=build_timeline(input_dir=source,output=self.base/'timeline')
        self.assertEqual(result['timeline_events'],1)
        self.assertEqual(result['records_seen'],6)
        self.assertEqual(sum(result['exclusion_reasons'].values()),5)
        self.assertEqual(before,sha256_file(source/'forensic_records.jsonl'))
        content=(self.base/'timeline/timeline_events.jsonl').read_text()
        self.assertNotIn('private',content)
        self.assertNotIn('"actor"',content)
        with closing(sqlite3.connect(self.base/'timeline/timeline.db')) as db:
            self.assertEqual(db.execute('select count(*) from timeline_events').fetchone()[0],1)

    def test_ties_sorted_by_id(self):
        source=fixture(self.base,[{'record_id':'z'},{'record_id':'a'}])
        build_timeline(input_dir=source,output=self.base/'timeline')
        data=[json.loads(line)['record_id'] for line in (self.base/'timeline/timeline_events.jsonl').read_text().splitlines()]
        self.assertEqual(data,['a','z'])

    def test_microseconds_order_after_second(self):
        source=fixture(self.base,[{'record_id':'second','timestamp_utc':'2022-08-16T22:36:41Z'},
                                  {'record_id':'fraction','timestamp_utc':'2022-08-16T22:36:41.710000Z'}])
        build_timeline(input_dir=source,output=self.base/'timeline')
        data=[json.loads(line)['record_id'] for line in (self.base/'timeline/timeline_events.jsonl').read_text().splitlines()]
        self.assertEqual(data,['second','fraction'])

    def test_timestamp_range_end_exclusive(self):
        source=fixture(self.base,[{}, {'record_id':'later','timestamp_utc':'2022-08-17T00:00:00Z'}])
        result=build_timeline(input_dir=source,output=self.base/'timeline',from_utc='2022-08-16T00:00:00Z',to_utc='2022-08-17T00:00:00Z')
        self.assertEqual(result['timeline_events'],1)
        self.assertEqual(result['exclusion_reasons']['outside_requested_interval'],1)

    def test_reject_tampered_input(self):
        source=fixture(self.base,[{}])
        with (source/'forensic_records.jsonl').open('ab') as stream:stream.write(b' ')
        with self.assertRaisesRegex(TimelineError,'hash mismatch'):
            build_timeline(input_dir=source,output=self.base/'timeline')

    def test_reject_sqlite_mismatch(self):
        source=fixture(self.base,[{}])
        with closing(sqlite3.connect(source/'forensic_records.db')) as db:
            db.execute('update forensic_records set record_id="altered"'); db.commit()
        with self.assertRaisesRegex(TimelineError,'Index/JSONL mismatch'):
            build_timeline(input_dir=source,output=self.base/'timeline')

    def test_reject_existing_destination(self):
        source=fixture(self.base,[{}]);dest=self.base/'timeline';dest.mkdir()
        with self.assertRaisesRegex(TimelineError,'already exists'):
            build_timeline(input_dir=source,output=dest)

    def test_reject_inside_source(self):
        source=fixture(self.base,[{}])
        with self.assertRaisesRegex(TimelineError,'outside|inside'):
            build_timeline(input_dir=source,output=source/'timeline')

    def test_reject_unknown_timezone(self):
        source=fixture(self.base,[{'timestamp_status':'unknown_timezone','timestamp_utc':None}])
        r=build_timeline(input_dir=source,output=self.base/'timeline')
        self.assertEqual(r['timeline_events'],0)
        self.assertEqual(r['exclusion_reasons']['timestamp_unavailable_or_uncertain'],1)

    def test_deterministic_timeline_hash(self):
        source=fixture(self.base,[{}, {'record_id':'second','timestamp_utc':'2022-09-01T12:00:00Z'}])
        a=build_timeline(input_dir=source,output=self.base/'a')
        b=build_timeline(input_dir=source,output=self.base/'b')
        self.assertEqual(a['timeline_events_jsonl_sha256'],b['timeline_events_jsonl_sha256'])

    def test_cross_export_overlap_flag_not_dedup(self):
        source=fixture(self.base,[{}, {'record_id':'other-export','event_type':'message','source_export':'GoogleMessages.tsv','timestamp_field':'Message Timestamp'}])
        result=build_timeline(input_dir=source,output=self.base/'timeline')
        self.assertEqual(result['timeline_events'],2)
        self.assertTrue(all(json.loads(line)['possible_cross_export_overlap'] for line in (self.base/'timeline/timeline_events.jsonl').read_text().splitlines()))

    def test_no_private_values_or_inferences(self):
        source=fixture(self.base,[{}]);build_timeline(input_dir=source,output=self.base/'timeline')
        e=json.loads((self.base/'timeline/timeline_events.jsonl').read_text().splitlines()[0])
        self.assertFalse(e['relationship_inferred'])
        self.assertNotIn('raw_data',e)
        self.assertNotIn('score',e)
        self.assertEqual(e['normalized_jsonl_byte_offset'],0)


if __name__=='__main__':unittest.main()
