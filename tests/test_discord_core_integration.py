"""Discord cached-message ingestion, timeline allowlist and deduplication."""
import csv
import json
from contextlib import closing
from pathlib import Path
import sqlite3
import tempfile
import unittest

from parsers.parser_manager import normalize_aleapp
from timeline.timeline_builder import build_timeline
from parsers.mapping_registry import mapping_for
from timeline.event_registry import event_rule


class TestDiscordCoreIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.aleapp = self.root / 'ALEAPP_Output_test'
        self.exports = self.aleapp / '_TSV Exports'
        self.exports.mkdir(parents=True)
        self.manifest = self.root / 'manifest.json'
        self.manifest.write_text(json.dumps({
            'case_id': 'CASE-DISCORD', 'run_id': 'run-d',
            'analysis': {'tool': 'ALEAPP', 'status': 'completed'}
        }), encoding='utf8')

    def write(self, name, header, rows):
        with (self.exports / name).open('w', encoding='utf-8-sig', newline='') as output:
            writer = csv.writer(output, delimiter='\t')
            writer.writerow(header)
            writer.writerows(rows)

    def build(self):
        norm = self.root / 'normalized'
        n = normalize_aleapp(aleapp_output=self.aleapp, manifest_path=self.manifest,
                             output=norm, progress_every=0)
        t = build_timeline(input_dir=norm, output=self.root / 'timeline')
        records = [json.loads(x) for x in (norm / 'forensic_records.jsonl').read_text(encoding='utf-8').splitlines()]
        events = [json.loads(x) for x in (self.root / 'timeline/timeline_events.jsonl').read_text(encoding='utf-8').splitlines()]
        return n, t, records, events

    def test_message_cache_dedup_keeps_all_normalized_rows_and_sources(self):
        name = 'Discord - Cached Messages (API cache).tsv'
        self.write(name, ['Timestamp','Username','Sender ID','Channel ID','Message ID', 'Content','Attachment','Source File'], [
            ['2026-10-28 15:04:36.374000+00:00','user','actor','chan','m-1','private text','','cache.db'],
            ['2026-10-28 15:04:36.374000+00:00','user','actor','chan','m-1','private text','','cache.db'],
            ['2026-10-28 15:05:00+00:00','other','actor2','chan','m-2','second text','photo.png','cache.db'],
            ['2026-10-28 15:06:00','user','actor','chan','m-3','naive time','','cache.db'],
        ])
        self.write('Discord - API Cache Entries.tsv', ['Sent','Received','URL','Entry Key'], [
            ['2026-10-28T00:00:00+00:00','','/api','cache-1']
        ])
        n,t,records,events = self.build()
        self.assertEqual(n['records_normalized'], 5)
        self.assertEqual(n['by_category']['discord'], 4)
        self.assertEqual(n['by_category']['discord_cache'], 1)
        self.assertEqual(t['timeline_events'], 2)
        self.assertEqual(t['exclusion_reasons']['duplicate_discord_cached_message'], 1)
        self.assertEqual([e['category'] for e in events], ['discord', 'discord'])
        self.assertTrue(all(e['time_meaning'] == 'recorded_discord_cached_message_timestamp' for e in events))
        self.assertTrue(all('Content' not in e and 'raw_data' not in e for e in events))
        messages = [r for r in records if r['category'] == 'discord']
        caches = [r for r in records if r['category'] == 'discord_cache']
        self.assertEqual(messages[0]['raw_data']['Content'], 'private text')
        self.assertEqual(messages[0]['source_record_id'], 'm-1')
        self.assertEqual(messages[3]['timestamp_status'], 'unknown_timezone')
        self.assertEqual(caches[0]['record_type'], 'observation')
        self.assertEqual(caches[0]['category'], 'discord_cache')
        with closing(sqlite3.connect(self.root / 'timeline/timeline.db')) as con:
            self.assertEqual(con.execute('PRAGMA quick_check').fetchone()[0], 'ok')
            self.assertEqual(con.execute('select count(*) from timeline_events').fetchone()[0], 2)

    def test_not_a_generic_discord_artifact(self):
        self.assertEqual(mapping_for('Discord - Cached Messages (API cache).tsv').name, 'explicit')
        self.assertEqual(mapping_for('Discord - API Cache Entries.tsv').record_type, 'observation')
        self.assertIsNotNone(event_rule('discord','discord_cached_message',
                                       'Discord - Cached Messages (API cache).tsv', 'Timestamp'))
        self.assertIsNone(event_rule('discord_cache','discord_api_cache_entry',
                                    'Discord - API Cache Entries.tsv','Sent'))
        self.assertIsNone(event_rule('discord','discord_cached_message',
                                    'Discord - Cached Messages (API cache).tsv', 'Edited Timestamp'))


if __name__ == '__main__': unittest.main()
