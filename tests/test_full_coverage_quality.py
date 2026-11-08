"""Regression checks for conservative mapping and forensic timeline quality."""
import csv
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from parsers.mapping_registry import mapping_for
from parsers.parser_manager import normalize_aleapp
from timeline.timeline_builder import TimelineError, build_timeline
from tests.test_timeline import fixture


class TestExpandedObservations(unittest.TestCase):
    def test_newly_classified_sources_are_not_actions(self):
        sources = {
            "Browser Data - ChatGPT Chat Information (Mister Skinnylegs).tsv": "browser_chat",
            "Browser Data - O365-Sharepoint user activity (Mister Skinnylegs).tsv": "office_activity",
            "Magisk - Configuration.tsv": "root_access",
            "Snapchat - Memories.tsv": "snapchat_media",
            "Chrome Autofill - Profiles.tsv": "chromium",
            "WhatsApp - User Profile.tsv": "whatsapp",
            "Telegram - Save to Gallery Settings.tsv": "telegram",
        }
        for filename, category in sources.items():
            with self.subTest(filename=filename):
                mapping = mapping_for(filename)
                self.assertEqual(mapping.name, 'explicit')
                self.assertEqual(mapping.category, category)
                self.assertEqual(mapping.record_type, 'observation')

    def test_unknown_export_remains_generic_observation(self):
        mapping = mapping_for('Some Future Unsupported App.tsv')
        self.assertEqual((mapping.name, mapping.category, mapping.record_type),
                         ('generic', 'other', 'observation'))


class TestQualityReports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        aleapp = self.root / 'ALEAPP_Output_quality' / '_TSV Exports'
        aleapp.mkdir(parents=True)
        self.aleapp = aleapp.parent
        self.exports = aleapp
        self.manifest = self.root / 'manifest.json'
        self.manifest.write_text(json.dumps({
            'case_id': 'CASE-QUALITY', 'run_id': 'run-quality',
            'analysis': {'tool': 'ALEAPP', 'status': 'completed'}
        }), encoding='utf8')

    def write_tsv(self, name, header, rows):
        with (self.exports / name).open('w', newline='', encoding='utf-8-sig') as out:
            wr = csv.writer(out, delimiter='\t')
            wr.writerow(header)
            wr.writerows(rows)

    def build(self):
        norm = self.root / 'normalized'
        normal = normalize_aleapp(aleapp_output=self.aleapp, manifest_path=self.manifest,
                                  output=norm, progress_every=0)
        timeline = build_timeline(input_dir=norm, output=self.root / 'timeline')
        return normal, timeline

    def test_no_event_from_unknown_timezone_or_account_metadata(self):
        self.write_tsv('Google Play Searches.tsv', ['Timestamp', 'Query'], [
            ['2026-11-03 12:00:00', 'private search term']
        ])
        self.write_tsv('Browser Data - ChatGPT Chat Information (Mister Skinnylegs).tsv',
                       ['Chat Updated Time', 'Title'], [['2026-11-03 12:00:00+00:00', 'private title']])
        self.write_tsv('Discord - Cached Messages (API cache).tsv',
                       ['Timestamp', 'Channel ID', 'Message ID', 'Content'], [
                           ['2026-11-03 12:00:00+00:00', 'channel', 'msg1', 'private body']
                       ])
        norm, timeline = self.build()
        self.assertEqual(norm['records_normalized'], 3)
        self.assertEqual(timeline['timeline_events'], 1)
        nq = json.loads((self.root / 'normalized/normalization_quality_report.json').read_text())
        tq = json.loads((self.root / 'timeline/timeline_quality_report.json').read_text())
        self.assertFalse(nq['unmapped_exports'])
        self.assertEqual(tq['records_excluded'], 2)
        self.assertTrue(tq['all_index_rows_checked_against_hashed_jsonl'])
        self.assertEqual(tq['timestamp_status_of_all_normalized_rows']['unknown_timezone'], 1)
        self.assertNotIn('private body', json.dumps(tq))
        self.assertNotIn('private title', json.dumps(nq))

    def test_duplicate_discord_variants_are_not_hidden(self):
        self.write_tsv('Discord - Cached Messages (API cache).tsv',
                       ['Timestamp', 'Channel ID', 'Message ID', 'Content', 'Source File'], [
                           ['2026-11-03 12:00:00+00:00', 'channel', 'msg1', 'same', 'page-A'],
                           ['2026-11-03 12:00:00+00:00', 'channel', 'msg1', 'same', 'page-B'],
                           ['2026-11-03 12:00:00+00:00', 'channel', 'msg1', 'DIFFERENT', 'page-C'],
                       ])
        norm, timeline = self.build()
        self.assertEqual(norm['records_normalized'], 3)
        self.assertEqual(timeline['timeline_events'], 2)
        self.assertEqual(timeline['exclusion_reasons']['duplicate_discord_cached_message'], 1)
        q = json.loads((self.root / 'timeline/timeline_quality_report.json').read_text())
        self.assertEqual(q['duplicate_suppression']['discord_exact_duplicates_suppressed'], 1)
        self.assertEqual(q['duplicate_suppression']['discord_conflicting_payload_variants_preserved'], 1)
        self.assertEqual(len(q['suppressed_exact_duplicate_source_references']), 1)
        self.assertNotIn('DIFFERENT', json.dumps(q))

    def test_all_records_index_verified_even_when_excluded(self):
        source = fixture(self.root, [
            {'record_id': 'event'},
            {'record_id': 'excluded', 'record_type': 'observation'},
        ])
        with closing(sqlite3.connect(source / 'forensic_records.db')) as con:
            con.execute("UPDATE forensic_records SET category = 'tampered' WHERE record_id = 'excluded'")
            con.commit()
        with self.assertRaisesRegex(TimelineError, 'Index/JSONL mismatch'):
            build_timeline(input_dir=source, output=self.root / 'timeline')


if __name__ == '__main__':
    unittest.main()
