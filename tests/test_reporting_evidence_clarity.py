"""Offline regression checks for evidence-led AURIX report wording.

These do not require a phone, cloud service, PDF browser, or existing case.
"""
from __future__ import annotations

import unittest
from reporting import insights
from reporting.data import _brief_cards, _evidence_conclusions


def _pair(rule: str, a: str, b: str, delta: int):
    return {'rule_id': rule, 'left_application': a, 'right_application': b,
            'left_source': 'Web Visits.tsv' if a == 'Chrome' else 'Messages.tsv',
            'right_source': 'Messages.tsv' if b != 'Android Shared Storage' else 'Downloads.tsv',
            'left_record_id': f'{rule}-left', 'right_record_id': f'{rule}-right',
            'left_time': '2026-11-04T17:00:00Z',
            'right_time': f'2026-11-04T17:{delta // 60:02d}:{delta % 60:02d}Z',
            'right_preview': 'photo.jpg'}


class ReportingClarityTests(unittest.TestCase):
    def test_browsing_kind_is_not_generic(self):
        self.assertNotIn('Other', insights.kind_label('communication_browsing_link'))
        f = {'finding_id': 'f1', 'kind': 'communication_browsing_link',
             'rule_id': 'message_browser_exact_url_v1', 'strength': 'moderate',
             'evidence_ids': ['c1', 'm1'], 'is_ai_generated': False,
             'explanation': 'recorded times 25 seconds apart'}
        g = insights.group_findings([f], {'c1': 'Chrome', 'm1': 'Discord'})
        self.assertIn('Discord message', g[0]['title'])
        self.assertIn('Chrome history', g[0]['title'])
        self.assertNotIn('Other rule', g[0]['title'])
        self.assertEqual(g[0]['delta_text'], '25 s apart')

    def test_browsing_card_does_not_imply_authorship(self):
        cards = _brief_cards([{'kind':'communication_browsing_link', 'title':'Shared exact url'}])
        self.assertIn('browser', cards[0]['title'])
        self.assertIn('does not establish who', cards[0]['explanation'])

    def test_two_distinct_findings_classes_are_not_conflated(self):
        groups = [{'kind':'communication_media_link', 'count':3},
                  {'kind':'communication_browsing_link','count':4},
                  {'kind':'ai_media_indicator','count':12}]
        obs = insights.key_observations(overview={'findings':19}, audit={}, groups=groups,
                                        rels={'by_kind_strength':[]}, span={}, image={})
        self.assertIn('7 rule-based correlation leads', obs[0])
        self.assertIn('12 unverified AI-media indicators', obs[0])
        self.assertIn('separate', obs[0])

    def test_hash_coverage_does_not_call_missing_candidates_changed(self):
        acq = {'scan_status':'incomplete', 'warnings':7,
               'integrity_details':{'matched':3529,'changed_or_unavailable':0,
                                    'uncovered_candidate_records':2}}
        assessment = insights.acquisition_assessment(acq)
        self.assertIn('3,529', assessment['summary'])
        self.assertIn('2 candidate', assessment['summary'])
        self.assertIn('incomplete', assessment['label'])
        chip = insights.cover_chips(verification={}, acquisition=acq,image={})[1]
        self.assertIn('3,529 verified', chip[2])
        self.assertIn('2 unverified', chip[2])

    def test_both_correlations_surface_with_source_refs(self):
        downloads = [_pair('message_download_url_v1','Discord','Android Shared Storage',92)]
        browsing = [_pair('message_browser_exact_url_v1','Chrome','Discord',25)]
        results = _evidence_conclusions([],downloads+browsing,[],{})
        headings = [x['heading'] for x in results]
        self.assertIn('Message and download metadata share exact URLs', headings)
        self.assertNotIn('Message and browser history share exact URLs', headings)
        for result in results:
            self.assertEqual(len(result['source_ids']),2)
            self.assertTrue('do not establish' in result['statement'] or 'does not establish' in result['statement'])


if __name__ == '__main__':
    unittest.main()
