"""Regression cases for AURIX media/Snapchat indexing and Discord download provenance."""
import csv
import json
from pathlib import Path
import tempfile
import unittest

from parsers.parser_manager import normalize_aleapp
from timeline.timeline_builder import build_timeline
from timeline.event_registry import event_rule


class TestMediaNormalizationIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.aleapp = self.root / 'ALEAPP_Output_fixture'
        self.exports = self.aleapp / '_TSV Exports'
        self.exports.mkdir(parents=True)
        self.manifest = self.root / 'manifest.json'
        self.manifest.write_text(json.dumps({
            'case_id': 'TEST-MEDIA', 'run_id': 'run-media',
            'analysis': {'tool': 'ALEAPP', 'status': 'completed', 'tool_version': 'fixture'}
        }))

    def add(self, filename, rows):
        with (self.exports / filename).open('w', encoding='utf-8-sig', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]), delimiter='\t')
            writer.writeheader(); writer.writerows(rows)

    def generate(self):
        norm = self.root / 'normalized-v2'
        summary = normalize_aleapp(aleapp_output=self.aleapp, manifest_path=self.manifest,
                                   output=norm, progress_every=0)
        events = build_timeline(input_dir=norm, output=self.root / 'timeline-v2')
        records = [json.loads(x) for x in (norm / 'forensic_records.jsonl').read_text().splitlines()]
        return summary, events, records

    def test_discord_owned_download_is_metadata_not_chat_proof(self):
        self.add('Emulated Storage Metadata - Downloads.tsv', [
            {'Date Added': '2026-11-04 16:19:09+00:00', 'Path': '/storage/emulated/0/Download/rifle.jpg',
             'Display Name': 'rifle.jpg', 'Owner Package Name': 'com.discord',
             'Download URI': 'https://cdn.discordapp.com/attachments/sample/file.jpg',
             'Source DB Path': 'collected/data/user/0/com.google.android.providers.media.module/databases/external.db'}
        ])
        summary, ev, recs = self.generate()
        self.assertEqual(summary['by_category']['downloads'], 1)
        self.assertEqual(ev['by_category']['downloads'], 1)
        rec = recs[0]
        self.assertEqual(rec['actor'], 'com.discord')
        self.assertEqual(rec['event_type'], 'download_indexed')
        self.assertTrue(rec['attributes']['Download URI'].startswith('https://cdn.discordapp.com/'))
        self.assertFalse(rec['source_artifact_verified'])
        self.assertIn('download', event_rule('downloads', 'download_indexed',
                                           'Emulated Storage Metadata - Downloads.tsv', 'Date Added').meaning)

    def test_images_and_provider_do_not_misreport_capture_events(self):
        self.add('Emulated Storage Metadata - Images.tsv', [
            {'Date Added':'2026-10-17 10:40:03+00:00', 'Date Taken':'2025-02-11 12:21:27+00:00',
             'Path':'/storage/emulated/0/DCIM/Camera/image.jpg', 'Latitude':'', 'Longitude':'',
             'Source DB Path':'external.db'},
            {'Date Added':'', 'Date Taken':'2025-02-11 12:21:27+00:00',
             'Path':'/storage/emulated/0/DCIM/Camera/only-date-taken.jpg', 'Latitude':'',
             'Longitude':'', 'Source DB Path':'external.db'},
        ])
        self.add('Samsung Media Provider - Files.tsv', [
            {'Date Added':'2026-10-17 10:40:03+00:00', 'Date Taken':'2025-02-11 12:21:27+00:00',
             'MIME Type':'image/jpeg', 'Path':'/storage/emulated/0/DCIM/Camera/image.jpg',
             'Owner Package':'com.sec.android.app.camera', 'Source DB Path':'media.db'},
        ])
        summary, ev, records = self.generate()
        self.assertEqual(summary['by_category'], {'media':1,'photos':2})
        self.assertEqual(ev['timeline_events'], 2)
        self.assertEqual([r['record_type'] for r in records if r['source_export']=='Emulated Storage Metadata - Images.tsv'],
                         ['event','observation'])
        self.assertEqual({r['event_type'] for r in records}, {'media_indexed'})
        self.assertFalse(records[0]['source_artifact_verified'])

    def test_snapchat_media_on_disk_no_remains_metadata(self):
        self.add('Snapchat - Chat Media.tsv', [
            {'Creation Timestamp':'2026-11-04 16:40:49.364000+00:00',
             'Conversation ID':'chat-1', 'Client Message ID':'msg-2',
             'Media Type':'chat_snap', 'On Disk':'NO', 'File Size (bytes)':'43734'},
        ])
        self.add('Snapchat - Snap Media.tsv', [
            {'Create Time':'2026-11-04 16:41:11.967000+00:00',
             'ID':'id-1', 'Media ID':'media-1','Format':'image_jpeg',
             'Has Location Info':'YES', 'Latitude':'32', 'Longitude':'35'},
        ])
        summary, ev, records = self.generate()
        self.assertEqual(summary['by_category']['snapchat_media'], 2)
        self.assertEqual(ev['by_category']['snapchat_media'], 2)
        self.assertEqual(records[0]['attributes']['On Disk'], 'NO')
        self.assertFalse(records[0]['source_artifact_verified'])

    def test_no_assumed_utc_for_naive_chat_creation(self):
        self.add('Snapchat - Chat Media.tsv', [
            {'Creation Timestamp':'2026-11-04 16:40:49', 'Conversation ID':'chat-1',
             'On Disk':'NO'},
        ])
        _, ev, recs = self.generate()
        self.assertEqual(ev['timeline_events'], 0)
        self.assertEqual(recs[0]['timestamp_status'], 'unknown_timezone')
        self.assertEqual(recs[0]['record_type'], 'observation')

    def test_ambiguous_files_are_not_treated_as_media(self):
        self.add('Emulated Storage Metadata - Files.tsv', [
            {'Key Timestamp':'2026-11-04 16:40:49+00:00','Path':'/storage/emulated/0/',
             'Display Name':'0', 'Size':'', 'Source DB Path':'external.db'},
        ])
        summary, ev, recs = self.generate()
        self.assertEqual(summary['by_category'], {'filesystem':1})
        self.assertEqual(ev['timeline_events'],0)
        self.assertEqual(recs[0]['record_type'],'observation')


if __name__=='__main__': unittest.main()
