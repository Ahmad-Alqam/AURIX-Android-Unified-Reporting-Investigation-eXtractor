"""Regression tests: retain raw records, suppress only proven cross-export equivalents."""
from contextlib import closing
import json
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import unittest

from parsers.timestamp_utils import parse_timestamp
from tests.test_timeline import fixture
from timeline.timeline_builder import build_timeline


COMPACT = 'SMS Messages.tsv'
COMBINED = 'SMS and MMS Messages.tsv'
DATE = '2026-10-01T10:11:12Z'


def sms(source, msgid='17', content='same message', direction='Received', *, row=1):
    raw = {'MSG ID':msgid,'Address':'Example','Body':content,
           'Date':'2026-10-01 10:11:12+00:00','Date Sent':'2026-10-01 10:11:00+00:00'}
    if source == COMPACT:
        raw['Type'] = direction
    else:
        raw.update({'Direction':direction,'Source Table':'sms','Message Type':'SMS'})
    return {'record_id':hashlib.sha256((source+':'+str(row)+':'+str(msgid)+':'+content).encode()).hexdigest(),
            'category':'sms','event_type':'sms_received' if source==COMPACT else 'message',
            'timestamp_field':'Date','source_export':source,'source_row':row,
            'timestamp_utc':DATE,'raw_data':raw}


class TestExactCrossExportIdentity(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def test_sms_exports_deduplicate_only_timeline_and_link_sources(self):
        src = fixture(self.base, [sms(COMPACT), sms(COMBINED)])
        result = build_timeline(input_dir=src,output=self.base/'timeline')
        self.assertEqual(result['timeline_events'],1)
        self.assertEqual(result['records_seen'],2)
        self.assertEqual(result['exclusion_reasons'],{'duplicate_sms_cross_export':1})
        with closing(sqlite3.connect(src/'forensic_records.db')) as db:
            self.assertEqual(db.execute('SELECT COUNT(*) FROM forensic_records').fetchone()[0],2)
        event = json.loads((self.base/'timeline/timeline_events.jsonl').read_text().splitlines()[0])
        self.assertEqual(event['source_export'],COMBINED)
        self.assertEqual(event['event_context'],'application_or_device_record')
        quality=json.loads((self.base/'timeline/timeline_quality_report.json').read_text())
        self.assertEqual(quality['duplicate_suppression']['sms_exact_cross_export_duplicates_suppressed'],1)
        self.assertEqual(quality['suppressed_exact_duplicate_source_references'][0]['canonical_record_id'],event['record_id'])
        self.assertNotIn('review', json.dumps(quality).lower())
        self.assertNotIn('same message', json.dumps(quality))

    def test_conflicts_and_ambiguous_source_duplicates_are_not_suppressed(self):
        cases=[
            [sms(COMPACT),sms(COMBINED,content='different')],
            [sms(COMPACT),sms(COMBINED,msgid='18')],
            [sms(COMPACT),sms(COMBINED,direction='Sent')],
            [sms(COMPACT,row=1),sms(COMPACT,row=2),sms(COMBINED)],
        ]
        for i, records in enumerate(cases):
            with self.subTest(case=i):
                base=self.base/str(i);base.mkdir()
                src=fixture(base,records)
                result=build_timeline(input_dir=src,output=base/'timeline')
                self.assertEqual(result['timeline_events'],len(records))

    def test_mms_is_not_equated_to_sms(self):
        other=sms(COMBINED)
        other['raw_data']['Message Type']='MMS'
        src=fixture(self.base,[sms(COMPACT),other])
        self.assertEqual(build_timeline(input_dir=src,output=self.base/'timeline')['timeline_events'],2)

    def test_root_logs_separate_from_application_events(self):
        src=fixture(self.base, [sms(COMPACT),{
            'record_id':'root','category':'root_access',
            'event_type':'superuser_request_logged','source_export':'Magisk - Superuser Log.tsv',
            'timestamp_field':'Request Time',
            'raw_data':{'Request Time':'2026-10-01 10:11:12+00:00'},
        }])
        result=build_timeline(input_dir=src,output=self.base/'timeline')
        self.assertEqual(result['by_event_context']['root_access_system_log'],1)
        self.assertEqual(result['by_event_context']['application_or_device_record'],1)

    def test_unknown_literal_is_missing_not_a_real_time(self):
        self.assertEqual(parse_timestamp('Unknown').status,'missing')
        self.assertEqual(parse_timestamp('n/a').status,'missing')
        self.assertEqual(parse_timestamp('2026-03-01 12:00:00').status,'unknown_timezone')
        self.assertEqual(parse_timestamp('2026-03-01 12:00:00+00:00').status,'parsed_utc')


if __name__ == '__main__':
    unittest.main()
