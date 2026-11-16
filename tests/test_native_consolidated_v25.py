"""Regressions for AURIX native v2.5. No phone, cloud or original evidence needed."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from test_investigation_phase import InvestigationPhaseTest, _record, _dump_json, _sha
from investigation.pipeline import build, verify
from investigation.evidence_index import SCHEMA_VERSION
from investigation.evidence_search import findings, related
from investigation.quality_audit import quality_audit
from investigation.timeline_views import timeline_events, timeline_audit
from acquisition.phone_collector import PhoneCollector
from acquisition.acquisition_manifest import write_manifest
from acquisition.diagnose import inspect


class NativeV25InvestigationTests(unittest.TestCase):
    def setUp(self):
        InvestigationPhaseTest.setUp(self)

    def rewrite(self):
        p=self.run/'normalized/forensic_records.jsonl'
        p.write_text(''.join(json.dumps(x)+'\n' for x in self.records),encoding='utf-8')
        summary=self.run/'normalized/normalization_summary.json'
        obj=json.loads(summary.read_text(encoding='utf-8'))
        obj.update(records_normalized=len(self.records),forensic_records_jsonl_sha256=_sha(p))
        _dump_json(summary,obj)

    def test_contact_identifier_is_source_link_not_identity_proof(self):
        self.records[2]['event_type']='sms_message'
        self.records.append(_record('contact-1','contacts','Contacts.tsv',
                                    '+962790123456',None,origin='observation'))
        self.records[-1]['raw_data']={'Phone Number':'+962790123456'}
        self.rewrite()
        build(self.run)
        linked=[x for x in related(self.run,'sms-1')
                if x['rule_id']=='message_contact_exact_identifier_v1']
        self.assertEqual(len(linked),1)
        self.assertIn('does not establish',linked[0]['explanation'])
        self.assertEqual(len([x for x in findings(self.run)
                              if x['kind']=='communication_contact_link']),1)
        self.assertEqual(verify(self.run)['missing_finding_refs'],0)

    def test_contact_unsupported_metadata_not_linked(self):
        self.records.append(_record('contact-1','contacts','Contacts.tsv',
                                    '+962790123456',None,origin='observation'))
        self.records[-1]['raw_data']={'Phone Number':'+962790123456'}
        self.records[2]['category']='discord_cache'
        self.records[2]['event_type']='discord_api_cache_entry'
        self.rewrite()
        build(self.run)
        self.assertFalse(any(x['rule_id']=='message_contact_exact_identifier_v1'
                             for x in related(self.run,'contact-1')))

    def test_review_does_not_promote_routine_browser_and_preserves_full_timeline(self):
        self.records[1]['event_type']='web_visit'
        self.records[1]['raw_data']={'URL':'https://example.org/notes?id=9'}
        for i in range(10):
            r=_record(f'message-{i}','snapchat','Snapchat - Messages (arroyo.db).tsv',
                      f'ordinary message {i}',f'2026-11-07T12:{i:02d}:00Z')
            self.records.append(r)
        self.rewrite()
        build(self.run)
        review=timeline_events(self.run,view='review',limit=100)
        self.assertTrue(all(x['review_basis'] != 'exact_source_link' for x in review))
        self.assertIn('record_id',review[0])
        self.assertEqual(len([x for x in review if x['record_id'].startswith('message-')]),3)
        self.assertEqual(len([x for x in timeline_events(self.run,view='focus',limit=100)
                              if x['record_id'].startswith('message-')]),10)
        self.assertTrue(timeline_audit(self.run)['review_is_presentation_only'])

    def test_review_does_not_call_technical_duplicate_an_independent_link(self):
        build(self.run)
        review=timeline_events(self.run,view='review',limit=50)
        self.assertFalse(any(r['review_basis']=='exact_source_link' for r in review))

    def test_uncertain_timestamps_and_unknown_apps_are_not_fabricated(self):
        self.records[-1]['timestamp_status']='unknown_timezone'
        self.records[-1]['timestamp_utc']=None
        self.records.append(_record('unknown-1','other','Unknown Export.tsv','one',None))
        self.records[-1]['timestamp_status']='missing'
        self.rewrite()
        original_hash=_sha(self.run/'normalized/forensic_records.jsonl')
        build(self.run)
        audit=quality_audit(self.run)
        self.assertEqual(audit['schema_version'],SCHEMA_VERSION)
        self.assertTrue(audit['timestamp_index_consistent'])
        self.assertEqual(audit['timestamp_status'].get('missing'),1)
        self.assertGreaterEqual(audit['timestamp_status'].get('unknown_timezone',0),1)
        self.assertGreaterEqual(audit['unknown_or_unspecified_application_records'],1)
        self.assertEqual(_sha(self.run/'normalized/forensic_records.jsonl'),original_hash)

    def test_schema_and_full_integrity(self):
        result=build(self.run)
        self.assertEqual(result['schema_version'],SCHEMA_VERSION)
        self.assertEqual(verify(self.run)['sqlite_integrity'],'ok')


class NativeV25AcquisitionTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.device=PhoneCollector.__new__(PhoneCollector)
        self.device.adb_path='adb'
        self.device.using_su=False
        self.device.connect=lambda:None
        self.device._is_regular_file=lambda _:True

    def test_targeted_app_usage_and_firefox_discovery_precede_generic_cap(self):
        usage='/data/system/usagestats/0/daily/12345'
        firefox='/data/user/0/org.mozilla.firefox/files/mozilla/default/places.sqlite'
        self.device._is_regular_file=lambda _:False
        calls=[]
        def response(script,timeout=20):
            calls.append(script)
            if 'find /data/system/usagestats ' in script:
                return usage
            if 'find /data/user/0/org.mozilla.firefox ' in script:
                return firefox
            return ''
        self.device._text=response
        found,warnings=self.device.discover()
        self.assertIn(usage,found)
        self.assertIn(firefox,found)
        self.assertTrue(any('find /data/system/usagestats ' in s for s in calls))
        self.assertTrue(any('find /data/user/0/org.mozilla.firefox ' in s for s in calls))

    def test_sqlite_sidecar_without_source_hash_remains_failed(self):
        remote='/data/user_de/0/com.topjohnwu.magisk/databases/sulogs.db-wal'
        self.device.discover=lambda:([remote],[])
        self.device._copy_bounded=lambda remote,partial,size: partial.write_bytes(b'hello')
        self.device._text=lambda script,timeout=20: ('5' if script.startswith('stat ') else '')
        manifest=self.device.collect(self.root,'TEST-CASE')
        data=json.loads(manifest.read_text(encoding='utf-8'))
        record=data['records'][0]
        self.assertEqual(record['status'],'failed')
        self.assertEqual(record['capture_attempts'],3)
        self.assertIn('SHA-256 unavailable',record['failure_detail'])
        self.assertFalse((manifest.parent/'collected'/remote.lstrip('/')).exists())

    def test_discord_access_warning_marks_scan_incomplete_even_without_failed_files(self):
        self.device.discover=lambda:([],['Discord cache not fully accessible: /data/user_de/0/com.discord/files'])
        manifest=self.device.collect(self.root,'TEST-WARN')
        obj=json.loads(manifest.read_text(encoding='utf-8'))
        self.assertEqual(obj['scan_status'],'incomplete')
        self.assertEqual(len(obj['records']),0)

    def test_acquisition_diagnostic_counts_failures_not_summary_warnings(self):
        run=self.root/'CASE'/'run-test'
        run.mkdir(parents=True)
        write_manifest(run,'rooted_usb',[
            {'source_path':'/data/user/0/app/db-wal','status':'failed',
             'reason':'PhoneError','capture_attempts':3,
             'failure_detail':'Source hash does not match captured bytes'}],
            ['PARTIAL USB ACQUISITION: 1 discovered candidate failed',
             'LIVE DEVICE: not an atomic snapshot'],scan_status='incomplete')
        audit=inspect(run)
        self.assertEqual(audit['failed_candidate_count'],1)
        self.assertEqual(audit['warning_notice_count'],2)
        self.assertTrue(audit['failed_candidates'][0]['integrity_failure'])


if __name__=='__main__':
    unittest.main()
