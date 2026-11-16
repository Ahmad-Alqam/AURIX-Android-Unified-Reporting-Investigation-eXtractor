"""Regression: incidental social/sign-in URLs remain searchable but not leads.

Preserve extracted records and exact-identifier associations. Do not promote
routine browser matches into findings, case brief stories, or reviewed events.
"""
from __future__ import annotations

import json
from pathlib import Path
import unittest

from test_investigation_phase import InvestigationPhaseTest, _sha, _dump_json
from investigation.pipeline import build, verify
from investigation.evidence_search import findings, related
from investigation.timeline_views import timeline_events
from reporting.evidence_first import evidence_stories
from reporting.data import snapshot
from reporting.generator import generate_reports


class IncidentalURLPolicyTests(unittest.TestCase):
    def setUp(self):
        InvestigationPhaseTest.setUp(self)

    def _rebuild_with_url(self, url: str):
        self.records[0]['raw_data']={'Content': f'Take a look: {url}'}
        self.records[1]['raw_data']={'URL': url}
        self.records[1]['event_type']='web_visit'
        self.records[1]['category']='chromium'
        self.records[1]['source_export']='Chrome - Web Visits.tsv'
        self.records[0]['source_export']='Discord - Cached Messages (API cache).tsv'
        self.records[0]['event_type']='discord_message_record_created'
        self.records[0]['raw_data']={'Message ID':'m1','Content':f'Take a look: {url}'}
        self.records[1]['timestamp_utc']='2026-11-07T10:00:20Z'
        norm=self.run/'normalized/forensic_records.jsonl'
        norm.write_text(''.join(json.dumps(r)+'\n' for r in self.records),encoding='utf-8')
        summ=self.run/'normalized/normalization_summary.json'
        doc=json.loads(summ.read_text(encoding='utf-8'))
        doc['forensic_records_jsonl_sha256']=_sha(norm)
        _dump_json(summ,doc)
        return _sha(norm)

    def test_routine_browser_links_remain_relationships_not_leads_or_report_stories(self):
        for url in ('https://vt.tiktok.com/ZSpQSvaRy/',
                    'https://example.edu/sign-in',
                    'https://example.edu/my.sharepoint.com/doc'):
            with self.subTest(url=url):
                original=self._rebuild_with_url(url)
                build(self.run)
                rules={x['rule_id'] for x in related(self.run,'chrome-1')}
                self.assertIn('message_browser_exact_url_v1',rules)
                self.assertTrue(all(x['strength']=='weak' for x in related(self.run,'chrome-1')
                                    if x['rule_id']=='message_browser_exact_url_v1'))
                self.assertFalse(any(x['kind'] in ('communication_browsing_link','cross_app_link')
                                     for x in findings(self.run)))
                data=snapshot(self.run)
                self.assertEqual(data['evidence_story_summary']['browser_rows'],0)
                self.assertFalse(any(s['kind']=='message_browser' for s in data['evidence_stories']))
                self.assertEqual(data['message_browser_examples'],[])
                self.assertFalse(any('browser history share exact' in c['heading'].lower()
                                     for c in data['evidence_conclusions']))
                self.assertEqual(verify(self.run)['sqlite_integrity'],'ok')
                self.assertEqual(_sha(self.run/'normalized/forensic_records.jsonl'),original)
                review=timeline_events(self.run,view='review',limit=50)
                self.assertFalse(any(x['review_basis']=='exact_source_link' for x in review))
                if url.endswith('ZSpQSvaRy/'):
                    out=Path(self.temp.name)/'reports'
                    result=generate_reports(self.run,out,fmt='html')
                    html=(Path(result['output_directory'])/'AURIX_Investigation_Case_Brief.html').read_text(encoding='utf-8')
                    self.assertNotIn('Matching browser rows',html)
                    self.assertNotIn('2 browser-history rows',html)
                    self.assertIn('not treated as evidence of a relevant event',html)

    def test_explicit_analyst_query_could_still_group_link_without_promoting(self):
        pair={'rule_id':'message_browser_exact_url_v1','relationship_id':'x',
              'left_application':'Chrome','left_record_id':'c1','left_preview':'Sign in',
              'left_source':'Web Visits.tsv','left_source_row':1,'left_time':'2026-11-15T17:32:20Z',
              'right_application':'Discord','right_record_id':'m1','right_preview':'example',
              'right_source':'Messages.tsv','right_source_row':1,'right_time':'2026-11-15T17:32:10Z'}
        self.assertEqual(evidence_stories([pair]),[])
        self.assertEqual(len(evidence_stories([pair],include_browser=True)),1)


if __name__=='__main__':unittest.main()
