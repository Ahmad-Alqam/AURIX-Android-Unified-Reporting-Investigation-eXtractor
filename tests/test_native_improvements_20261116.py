"""Regressions for native acquisition stability, focused timeline, and exact URL leads."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from test_investigation_phase import InvestigationPhaseTest, _record, _dump_json, _sha
from investigation.pipeline import build, verify
from investigation.evidence_search import findings, related
from investigation.timeline_views import timeline_events, timeline_audit
from acquisition.phone_collector import PhoneCollector


class NativeTimelineAndLinks(unittest.TestCase):
    def setUp(self):
        InvestigationPhaseTest.setUp(self)

    def _rewrite(self):
        norm = self.run / 'normalized/forensic_records.jsonl'
        norm.write_text(''.join(json.dumps(r)+'\n' for r in self.records), encoding='utf-8')
        summary = self.run / 'normalized/normalization_summary.json'
        s = json.loads(summary.read_text(encoding='utf-8'))
        s['records_normalized'] = len(self.records)
        s['forensic_records_jsonl_sha256'] = _sha(norm)
        _dump_json(summary,s)

    def test_focus_shows_daily_browser_sample_while_preserving_all_history(self):
        # All 12 browser records are eligible upstream events.
        for i in range(12):
            r = _record(f'visit-{i}', 'chromium', 'Chrome - Web Visits.tsv',
                        f'https://example.org/{i}',f'2026-11-07T12:{i:02d}:00Z')
            r['event_type']='web_visit'
            r['raw_data']={'URL':f'https://example.org/{i}'}
            self.records.append(r)
        self._rewrite()
        with closing(sqlite3.connect(self.run/'timeline/timeline.db')) as c:
            c.executemany('INSERT INTO timeline_events VALUES(?)',
                          [(r['record_id'],) for r in self.records if r['record_id'].startswith('visit-')])
            c.commit()
        source_hash = _sha(self.run/'normalized/forensic_records.jsonl')
        build(self.run)
        focused = timeline_events(self.run,view='focus', limit=200)
        browser_focus = [r for r in focused if r['record_id'].startswith('visit-')]
        self.assertEqual(len(browser_focus),2)
        self.assertTrue(all('representative browser visits' in r['focus_note'] for r in browser_focus))
        self.assertEqual(len([r for r in timeline_events(self.run,view='investigator',limit=200)
                              if r['record_id'].startswith('visit-')]),12)
        self.assertEqual(len([r for r in timeline_events(self.run,view='focus',application='Chrome',limit=200)
                              if r['record_id'].startswith('visit-')]),12)
        self.assertEqual(timeline_audit(self.run)['focus_browser_sample_per_utc_day'],2)
        self.assertEqual(_sha(self.run/'normalized/forensic_records.jsonl'),source_hash)
        self.assertEqual(verify(self.run)['missing_finding_refs'],0)

    def test_exact_message_browser_url_searchable_but_not_promoted(self):
        self.records[1]['event_type']='web_visit'
        self.records[1]['raw_data']={'URL':'https://example.org/notes?id=9'}
        self._rewrite()
        build(self.run)
        linked=[x for x in related(self.run,'chrome-1')
                if x['rule_id']=='message_browser_exact_url_v1']
        self.assertEqual(len(linked),1)
        discoveries=[f for f in findings(self.run) if f['kind']=='communication_browsing_link']
        self.assertEqual(discoveries, [])
        review = timeline_events(self.run,view='review',limit=200)
        matching = [x for x in review if x['record_id']=='chrome-1']
        self.assertTrue(all(x['review_basis'] != 'exact_source_link' for x in matching))

    def test_exact_url_outside_24_hours_not_promoted(self):
        self.records[1]['event_type']='web_visit'
        self.records[1]['timestamp_utc']='2026-11-15T10:03:00Z'
        self.records[1]['raw_data']={'URL':'https://example.org/notes?id=9'}
        self._rewrite()
        build(self.run)
        self.assertFalse(any(f['kind']=='communication_browsing_link'
                             for f in findings(self.run)))

    def test_discord_api_cache_url_does_not_become_message_link(self):
        self.records[1]['event_type']='web_visit'
        self.records[1]['raw_data']={'URL':'https://example.org/notes?id=9'}
        self.records[0]['source_export']='Discord - API Cache Entries.tsv'
        self.records[0]['event_type']='discord_api_cache_entry'
        self._rewrite()
        build(self.run)
        self.assertFalse(any(x['rule_id']=='message_browser_exact_url_v1'
                             for x in related(self.run,'chrome-1')))


class NativeSidecarCollection(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.workspace=Path(self.temp.name)
        self.remote='/data/user_de/0/com.topjohnwu.magisk/databases/sulogs.db-wal'
        self.collector=PhoneCollector.__new__(PhoneCollector)
        self.collector.adb_path='adb'
        self.collector.using_su=False

    @staticmethod
    def _sha(data):
        return hashlib.sha256(data).hexdigest()

    def _collect(self,payloads,post_hashes):
        copied=[]
        def fake_copy(remote,partial,size):
            content=payloads[len(copied)]
            copied.append(content)
            partial.write_bytes(content)
        call_no=[0]
        def fake_text(script,timeout=20):
            if script.startswith('stat -c'):
                return '5'
            if script.startswith('sha256sum'):
                ix=call_no[0];call_no[0]+=1
                return post_hashes[ix] + '  source.db-wal'
            raise AssertionError(script)
        self.collector._copy_bounded=fake_copy
        self.collector._text=fake_text
        self.collector._is_regular_file=lambda remote:True
        self.collector.connect=lambda:None
        self.collector.discover=lambda:([self.remote],[])
        return self.collector.collect(self.workspace,'CASE-TEST')

    def test_volatile_sidecar_retries_after_hash_mismatch(self):
        one=b'hello';two=b'world'
        manifest=self._collect([one,two],[self._sha(one),self._sha(two),
                                          self._sha(two),self._sha(two)])
        record=json.loads(manifest.read_text(encoding='utf-8'))['records'][0]
        self.assertEqual(record['status'],'collected')
        self.assertEqual(record['capture_attempts'],2)
        self.assertEqual(record['sha256'],self._sha(two))
        self.assertEqual(record['verification'],'source_hash_matched_before_and_after_copy')

    def test_repeated_mismatches_remain_explicitly_failed(self):
        # All three acquired copies fail the post-copy source hash check.
        data=b'hello';bad=self._sha(b'world');good=self._sha(data)
        manifest=self._collect([data,data,data],[good,bad,good,bad,good,bad])
        record=json.loads(manifest.read_text(encoding='utf-8'))['records'][0]
        self.assertEqual(record['status'],'failed')
        self.assertEqual(record['capture_attempts'],3)
        self.assertIn('Source hash does not match captured bytes',record['failure_detail'])
        self.assertFalse((manifest.parent/'collected'/self.remote.lstrip('/')).exists())

    def test_discord_permission_error_is_preserved(self):
        self.collector._is_regular_file=lambda x:False
        def fake_text(cmd,timeout=20):
            if '/data/user_de/0/com.discord/files' in cmd:
                return 'find: /data/user_de/0/com.discord/files: Permission denied'
            return ''
        self.collector._text=fake_text
        _, warnings=self.collector.discover()
        self.assertTrue(any('Discord cache not fully accessible:' in w for w in warnings))
        self.assertTrue(any('Discord scan diagnostic:' in w and 'Permission denied' in w
                            for w in warnings))

    def test_discord_listing_filters_before_limit(self):
        seen=[]
        self.collector._is_regular_file=lambda x:False
        def fake_text(cmd,timeout=20):
            seen.append(cmd)
            return ''
        self.collector._text=fake_text
        self.collector.discover()
        commands=[x for x in seen if '/com.discord/files' in x and 'find ' in x]
        self.assertTrue(commands)
        self.assertTrue(any('-name ' in x and 'store_messages_cache_v*' in x
                            and x.index('store_messages_cache_v*') < x.index('head -n')
                            for x in commands))


if __name__=='__main__': unittest.main()
