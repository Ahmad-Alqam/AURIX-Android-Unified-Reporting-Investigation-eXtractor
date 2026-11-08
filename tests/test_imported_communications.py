"""Source-specific ALEAPP message mappings: no guesses, no raw message body in timeline."""
import csv
import json
from pathlib import Path
import tempfile
import unittest

from parsers.artifact_normalizer import normalize_row
from parsers.mapping_registry import mapping_for
from parsers.parser_manager import normalize_aleapp
from timeline.event_eligibility import evaluate
from timeline.timeline_builder import build_timeline


class TestCommunicationMapping(unittest.TestCase):
    def record(self, filename, row):
        return normalize_row(case_id='case', run_id='run', source_export=filename,
                             source_sha256='a'*64, source_row=1, row=row,
                             mapping=mapping_for(filename)).as_dict()

    def test_imported_message_exports_map_to_typed_events(self):
        cases = [
            ('Teams - Messages.tsv', 'teams', 'Timestamp'),
            ('Google Chat - Messages.tsv', 'google_chat', 'Message Timestamp'),
            ('Instagram - Direct Messages.tsv', 'instagram', 'Timestamp'),
            ('Threema - Messages.tsv', 'threema', 'Created'),
            ('MeWe - Chat.tsv', 'mewe', 'Timestamp'),
            ('Kik Messages.tsv', 'kik', 'Timestamp'),
            ('Line - Messages.tsv', 'line', 'Start Time'),
            ('Viber - Messages.tsv', 'viber', 'Message Date'),
            ('GETTR - Messages.tsv', 'gettr', 'Message Timestamp'),
            ('TikTok - Messages.tsv', 'tiktok', 'Timestamp'),
            ('ProtonMail - Messages.tsv', 'email', 'Message Timestamp'),
        ]
        for source, category, ts_field in cases:
            with self.subTest(source=source):
                rec = self.record(source, {ts_field: '2022-08-16 22:36:41+00:00',
                                           'Message': 'private message'})
                self.assertEqual(rec['category'], category)
                self.assertEqual(rec['record_type'], 'event')
                self.assertEqual(evaluate(rec, rec['timestamp_field'])[0], 'included')

    def test_unverified_time_format_is_not_placed(self):
        rec = self.record('Google Voice - Messages.tsv', {'Timestamp': '2022/07/27 13:18:37'})
        self.assertEqual(rec['category'], 'google_voice')
        self.assertEqual(rec['timestamp_status'], 'unrecognized_format')
        self.assertEqual(evaluate(rec, rec['timestamp_field'])[0], 'timestamp_unavailable_or_uncertain')

    def test_wire_epoch_sentinel_is_not_event(self):
        r = self.record('Wire Messages.tsv', {'Date / Time Sent': '1970-01-01 00:00:00+00:00'})
        self.assertEqual(r['record_type'], 'observation')
        r2 = self.record('Wire Messages.tsv', {'Date / Time Sent': '2022-08-16 22:36:41+00:00'})
        self.assertEqual(evaluate(r2, r2['timestamp_field'])[0], 'included')

    def test_high_volume_metadata_not_user_activity(self):
        for source, field in [
            ('Netstats.tsv', 'Bucket Start'), ('battery_usage_v4.tsv','Timestamp'),
            ('FCM Dump.tsv','Timestamp'), ('Image Manager Cache.tsv','Timestamp Last Modified'),
            ('Usage Stats.tsv','Timestamp / Last Time Active'),
        ]:
            with self.subTest(source=source):
                r = self.record(source, {field: '2022-08-16 22:36:41+00:00'})
                self.assertNotEqual(r['category'], 'other')
                self.assertEqual(r['record_type'], 'observation')
                self.assertEqual(evaluate(r, r['timestamp_field'])[0], 'not_event')

    def test_message_body_not_in_timeline_jsonl(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            exp = base/'ALEAPP_Output_test'/'_TSV Exports'
            exp.mkdir(parents=True)
            with (exp/'Teams - Messages.tsv').open('w',newline='',encoding='utf8') as f:
                wr = csv.writer(f,delimiter='\t')
                wr.writerow(['Timestamp','Content','Conversation ID','Message ID'])
                wr.writerow(['2022-08-16 22:36:41+00:00','PRIVATE-AURIX-PAYLOAD','c1','m1'])
            manifest=base/'manifest.json'
            manifest.write_text(json.dumps({'case_id':'CASE','run_id':'run','analysis':{'tool':'ALEAPP','status':'completed'}}))
            normalize_aleapp(aleapp_output=exp.parent, manifest_path=manifest,output=base/'normalized',progress_every=0)
            s=build_timeline(input_dir=base/'normalized', output=base/'timeline')
            self.assertEqual(s['timeline_events'],1)
            timeline=(base/'timeline'/'timeline_events.jsonl').read_text()
            self.assertNotIn('PRIVATE-AURIX-PAYLOAD',timeline)
            self.assertEqual(json.loads(timeline)['category'],'teams')


if __name__ == '__main__':
    unittest.main()
