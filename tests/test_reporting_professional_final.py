"""Professional report wording and source-bound contextual message coverage.

No artificial evidence is introduced by the reporting layer; these in-memory
records only test the selection mechanism.
"""
import sqlite3
import unittest
from pathlib import Path

from reporting.evidence_first import contextual_messages, chronological_case_events, possible_account


class ProfessionalReportTests(unittest.TestCase):
    def _case(self):
        db = sqlite3.connect(':memory:')
        db.execute('''CREATE TABLE artifacts (
            record_id TEXT, application TEXT, event_type TEXT, preview TEXT,
            timestamp_utc TEXT, source_export TEXT, source_row INTEGER,
            source_type TEXT, category TEXT)''')
        samples = [
            ('D43','Discord','17:32:11','I finally got the pictures of what was inside that bag. Take a look and tell me what you think.',43),
            ('D45','Discord','17:32:35',"Here is the second picture. The rifle looks serious.",45),
            ('D47','Discord','17:32:50',"Remember the car I told you about? This is the photo. I could not tell who was driving.",47),
            ('D48','Discord','17:32:57','This is the place I mentioned earlier. Does it look familiar?',48),
            ('D49','Discord','17:33:10',"I downloaded all five photos. They're saved on my phone now.",49),
            ('D50','Discord','17:33:19','Keep another copy of the handgun picture. I want to compare it with the original later.',50),
            ('S64','Snapchat','17:35:23','Did you get all three weapon pictures? The handgun, rifle, and knife were apparently found together.',1064),
            ('S65','Snapchat','17:35:41','I have them saved, the photos and the messages are still on my phone.',1065),
            ('S66','Snapchat','17:35:46','That car and the location might be connected, but we need more information.',1066),
            ('D99','Discord','17:33:40','See you at lunch tomorrow afternoon!',99),
        ]
        for rid,app,time,preview,row in samples:
            db.execute('INSERT INTO artifacts VALUES (?,?,?,?,?,?,?,?,?)',
                       (rid,app,'discord_cached_message_record' if app=='Discord' else 'message_received',
                        preview, '2026-11-15T'+time+'Z',app+' - Messages.tsv',row,
                        'normalized','communications'))
        db.commit()
        story = {'kind':'message_file',
                 'message':{'id':'D43','application':'Discord','time':'2026-11-15T17:32:11Z'},
                 'peer_count':3,
                 'peers':[{'id':'F1','time':'2026-11-15T17:33:44Z','preview':'handgun.jpg','export':'Downloads.tsv','row':6}]}
        return db,story

    def test_critical_location_and_claimed_download_messages_are_retained(self):
        db,story=self._case()
        with db:
            messages=contextual_messages(db,[story])
        rows={(m['application'],m['source_row']) for m in messages}
        self.assertTrue({('Discord',43),('Discord',48),('Discord',49),('Discord',50),
                         ('Snapchat',1064),('Snapchat',1065),('Snapchat',1066)} <= rows)
        self.assertNotIn(('Discord',99),rows)
        sequence=chronological_case_events([story],messages)
        self.assertEqual([x['time'] for x in sequence],sorted(x['time'] for x in sequence))
        self.assertIn('five photos',next(x['quote'] for x in sequence if x['source_row']==49))
        summary=possible_account([story],messages)
        self.assertIn('claiming', summary['description'])
        self.assertIn('place', summary['description'])
        self.assertIn('not independently establish a transfer',summary['description'])
        self.assertIn('not a confirmed sequence',summary['description'])
        db.close()

    def test_both_covers_use_professional_language(self):
        root=Path(__file__).resolve().parents[1]/'reporting'/'templates'
        brief=(root/'nontechnical.html.j2').read_text(encoding='utf-8')
        tech=(root/'technical.html.j2').read_text(encoding='utf-8')
        macros=(root/'_macros.html.j2').read_text(encoding='utf-8')
        self.assertIn('Investigation Case Brief',brief)
        self.assertIn('Digital Forensic Investigation Report',tech)
        self.assertIn('Assessment of the recorded sequence',brief)
        for unwanted in ('plain-English','Clear-language edition','Technical edition','Possible storyline','confirmed plot'):
            self.assertNotIn(unwanted,brief+tech)
        self.assertIn('Report version:',macros)

    def test_no_context_when_unlinked(self):
        db,story=self._case()
        self.assertEqual(contextual_messages(db,[]),[])
        self.assertFalse(possible_account([],[])['supported'])
        db.close()


if __name__ == '__main__':
    unittest.main()
