"""No plot is invented: brief quotes only indexed records near cited evidence."""
import sqlite3
import unittest
from reporting.evidence_first import contextual_messages, possible_account, evidence_stories


class ContextualStoryTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.row_factory = sqlite3.Row
        self.db.execute('''CREATE TABLE artifacts (
            record_id TEXT, application TEXT, event_type TEXT, preview TEXT,
            timestamp_utc TEXT, source_export TEXT, source_row INTEGER,
            source_type TEXT, category TEXT)''')

    def tearDown(self):
        self.db.close()

    def row(self, ident, app, text, ts, row=1):
        self.db.execute('''INSERT INTO artifacts VALUES (?,?,?,?,?,?,?,?,?)''',
                        (ident,app,'message received',text,ts,'Messages.tsv',row,'normalized','communications'))

    @staticmethod
    def story():
        return [{'kind':'message_file','message':{'id':'anchor','application':'Discord',
                 'time':'2026-11-15T17:32:11Z'},'peers':[{'id':'file1'}]}]

    def test_includes_relevant_multisource_messages_but_excludes_routine_and_unrelated_dates(self):
        self.row('anchor','Discord','I have the pictures inside the bag','2026-11-15T17:32:11Z')
        self.row('next','Snapchat','I saved the handgun and rifle pictures','2026-11-15T17:35:23Z',2)
        self.row('coffee','Snapchat','Are we still getting coffee tomorrow?','2026-11-15T17:36:33Z',3)
        self.row('old','Discord','Pictures from last week','2026-11-01T17:32:11Z',4)
        found = contextual_messages(self.db,self.story())
        self.assertEqual([x['record_id'] for x in found],['anchor','next'])
        account=possible_account(self.story(),found)
        self.assertTrue(account['supported'])
        self.assertIn('photographs',account['description'])
        self.assertIn('weapons mentioned in messages',account['description'])
        self.assertIn('not a confirmed sequence',account['description'])
        self.assertNotIn('criminal plot',account['description'])
        self.assertEqual(account['source_ids'],['anchor','next'])

    def test_no_anchor_no_story(self):
        self.row('other','Discord','The rifle pictures were saved','2026-11-15T17:32:21Z')
        self.assertEqual(contextual_messages(self.db,self.story()),[])
        self.assertFalse(possible_account([],[])['supported'])

    def test_source_quotations_never_mutate_database(self):
        self.row('anchor','Discord','I downloaded the photos','2026-11-15T17:32:11Z')
        before=self.db.execute('SELECT * FROM artifacts').fetchall()[0]['preview']
        result=contextual_messages(self.db,self.story())
        self.assertEqual(result[0]['preview'],before)
        self.assertEqual(self.db.execute('SELECT * FROM artifacts').fetchall()[0]['preview'],before)


if __name__=='__main__':unittest.main()
