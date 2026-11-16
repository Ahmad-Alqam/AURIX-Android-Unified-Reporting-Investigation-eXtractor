"""Regression checks: reports describe source evidence, not a suspicion queue."""
from __future__ import annotations
import pathlib
import unittest
from reporting.evidence_first import evidence_stories,evidence_overview,varied_media


def pair(rule='message_download_url_v1', *, msg='m1', file='f1',
         digest='u1', app='Discord', preview='example.png'):
    if rule == 'message_browser_exact_url_v1':
        return dict(rule_id=rule, relationship_id=file, shared_value_digest=digest,
            left_record_id=file,left_application='Chrome',left_preview='Page title',
            left_source='Web Visits.tsv',left_source_row=28,left_time='2026-11-15T17:32:30Z',
            right_record_id=msg,right_application=app,right_preview='https://example.invalid/',
            right_source='Messages.tsv',right_source_row=3,right_time='2026-11-15T17:32:11Z')
    return dict(rule_id=rule,relationship_id=file,shared_value_digest=digest,
        left_record_id=msg,left_application=app,left_preview='I have the photo',
        left_source='Messages.tsv',left_source_row=3,left_time='2026-11-15T17:32:11Z',
        right_record_id=file,right_application='Android Shared Storage',right_preview=preview,
        right_source='Downloads.tsv',right_source_row=7,right_time='2026-11-15T17:33:45Z')


class EvidenceFirstTests(unittest.TestCase):
    def test_multiple_download_urls_one_message_are_one_documented_group(self):
        rows=[pair(file='f1',digest='a',preview='handgun.jpg'),
              pair(file='f2',digest='b',preview='knife.jpg'),
              pair(file='f3',digest='c',preview='car.jpg')]
        stories=evidence_stories(rows)
        self.assertEqual(len(stories),1)
        self.assertEqual(stories[0]['peer_count'],3)
        self.assertIn('handgun.jpg',stories[0]['observation'])
        self.assertIn('94 seconds apart',stories[0]['observation'])
        self.assertIn('does not establish',stories[0]['interpretation'])
        self.assertEqual(len(set(stories[0]['record_ids'])),4)

    def test_browser_duplicate_rows_are_not_independent_events(self):
        rows=[pair('message_browser_exact_url_v1',file='w1',digest='url1'),
              pair('message_browser_exact_url_v1',file='w2',digest='url1'),
              pair('message_browser_exact_url_v1',file='w3',digest='url2')]
        self.assertEqual(evidence_stories(rows),[], 'routine browsing must not appear in a default report')
        stories=evidence_stories(rows,include_browser=True)
        self.assertEqual(len(stories),2)
        self.assertEqual(sorted(v['peer_count'] for v in stories),[1,2])
        self.assertEqual(evidence_overview(stories)['browser_rows'],3)
        self.assertIn('may reflect one event',stories[0]['interpretation'])

    def test_does_not_promote_unrelated_links_or_ambiguous_attribution(self):
        rows=[pair(rule='cross_application_exact_url_v2')]
        self.assertEqual(evidence_stories(rows),[])
        wrong=pair('message_browser_exact_url_v1')
        wrong['left_application']='Discord'
        self.assertEqual(evidence_stories([wrong]),[])

    def test_media_previews_diverse_and_verified(self):
        items=[dict(label='handgun',source_sha256='a'),dict(label='handgun',source_sha256='b'),
               dict(label='flag_or_emblem',source_sha256='c'),dict(label='knife',source_sha256='d'),
               dict(label='rifle',source_sha256='e'),dict(label='unknown',source_sha256=None)]
        out=varied_media(items,allowed_labels={'handgun','knife','rifle'})
        self.assertEqual([v['label'] for v in out],['handgun','knife','rifle'])

    def test_templates_avoid_general_suspicion_checklist(self):
        root=pathlib.Path(__file__).resolve().parents[1]/'reporting'/'templates'
        brief=(root/'nontechnical.html.j2').read_text(encoding='utf-8')
        self.assertIn('Documented evidence connections',brief)
        self.assertIn('{{ story.message.export }}',brief)
        self.assertIn('source',brief.lower())
        self.assertNotIn('Suggested responsible next steps',brief)
        self.assertNotIn('coffee tomorrow',brief)

if __name__=='__main__':unittest.main()
