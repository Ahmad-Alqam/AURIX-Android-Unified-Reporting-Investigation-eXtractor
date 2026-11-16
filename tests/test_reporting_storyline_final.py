"""Regression tests for source-grounded nontechnical storyline, v2.6 index."""
import unittest
from reporting.evidence_first import chronological_case_events, possible_account
from reporting.insights import curate_chronology


class CaseStorylineRefinementTests(unittest.TestCase):
    def setUp(self):
        self.anchor={'record_id':'msg1','application':'Discord','preview':'Photos inside a bag',
          'timestamp_utc':'2026-11-15T17:32:11Z','source_export':'Discord.tsv','source_row':43,
          'themes':['photographs','a bag']}
        self.other={'record_id':'msg2','application':'Snapchat','preview':'I saved the rifle pictures',
          'timestamp_utc':'2026-11-15T17:35:23Z','source_export':'Snapchat.tsv','source_row':1064,
          'themes':['photographs','saved copies','weapons mentioned in messages']}
        self.story={'kind':'message_file','message':{'id':'msg1','application':'Discord',
            'time':'2026-11-15T17:32:11Z'},'peer_count':2,
          'peers':[{'id':'file1','time':'2026-11-15T17:33:44Z','preview':'handgun.jpg',
                    'export':'Downloads.tsv','row':6},
                   {'id':'file2','time':'2026-11-15T17:33:47Z','preview':'car.jpg',
                    'export':'Downloads.tsv','row':8}]}

    def test_sequence_is_utc_sorted_and_keeps_original_source_context(self):
        seq=chronological_case_events([self.story],[self.other,self.anchor])
        self.assertEqual([e['kind'] for e in seq],['message','file_metadata','message'])
        self.assertEqual(seq[0]['source_row'],43)
        self.assertEqual(seq[1]['source_record_ids'],['file1','file2'])
        self.assertIn('handgun.jpg',seq[1]['quote'])
        self.assertNotIn('file was downloaded',seq[1]['quote'])
        self.assertEqual(seq[-1]['source'],'Snapchat.tsv')

    def test_unlinked_browser_matches_do_not_enter_sequence(self):
        tech={'kind':'message_browser','message':{'id':'web'},
              'peers':[{'id':'b1','time':'2026-11-15T17:33:40Z'}]}
        seq=chronological_case_events([tech,self.story],[self.anchor])
        self.assertEqual(len([e for e in seq if e['kind']=='file_metadata']),1)
        self.assertFalse(any('browser' in e['label'].lower() for e in seq))

    def test_summary_never_invents_the_same_conversation(self):
        account=possible_account([self.story],[self.anchor,self.other])
        self.assertTrue(account['supported'])
        self.assertIn('not a confirmed sequence',account['description'])
        self.assertIn('not independently establish a transfer',account['description'])
        self.assertNotIn('committed',account['description'])

    def test_detailed_case_summary_only_mentions_words_in_source(self):
        messages=[self.anchor,self.other,
            dict(self.anchor,record_id='a2',preview='Here is another photo',timestamp_utc='2026-11-15T17:32:20Z'),
            dict(self.anchor,record_id='a3',preview='Look at the picture',timestamp_utc='2026-11-15T17:32:30Z'),
            dict(self.other,record_id='a4',preview='The rifle photograph',timestamp_utc='2026-11-15T17:35:40Z')]
        summary=possible_account([self.story],messages)['description']
        self.assertIn('bag',summary)
        self.assertNotIn('car photograph',summary)
        self.assertNotIn('handgun picture',summary)
        self.assertIn('A separate Snapchat export',summary)

    def test_no_link_means_no_imagined_plot(self):
        account=possible_account([], [self.anchor,self.other])
        self.assertFalse(account['supported'])
        self.assertEqual(chronological_case_events([],[]),[])

    def test_technical_selected_chronology_has_no_random_samples(self):
        l={'record_id':'linked','timestamp_utc':'2026-11-15T17:32:11Z','preview':'picture'}
        h={'record_id':'random','timestamp_utc':'2021-11-15T17:32:11Z','preview':'an ordinary message'}
        result=curate_chronology([l],[h],spread=0)
        self.assertEqual(result['linked_count'],1)
        self.assertEqual(result['sample_count'],0)
        self.assertEqual([r['record_id'] for r in result['rows']],['linked'])
        self.assertIn('full index',result['rule'])


if __name__=='__main__':
    unittest.main()
