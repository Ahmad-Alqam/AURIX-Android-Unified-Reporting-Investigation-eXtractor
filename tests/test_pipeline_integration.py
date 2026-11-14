"""Integration tests: safe automatic postprocess + offline reprocessing."""
from contextlib import redirect_stdout
from io import StringIO
import csv
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from acquisition import cli
import main as launcher


class TestIntegration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.run = self.base / 'CASE-TEST' / 'run-0001'
        exports = self.run / 'aleapp-report' / 'ALEAPP_Output_test' / '_TSV Exports'
        exports.mkdir(parents=True)
        self.exports = exports
        self.manifest = self.run / 'manifest.json'
        self.manifest.write_text(json.dumps({
            'case_id': 'CASE-TEST', 'run_id': 'run-0001',
            'analysis': {'tool': 'ALEAPP', 'status': 'completed', 'tool_version': 'v2026.4.3'},
            'records': [{'status': 'hashed_baseline'}], 'source_type': 'imported_directory', 'warnings': [], 'scan_status': 'completed'
        }), encoding='utf-8')
        self.write_rows('Web Visits.tsv', ['Visit Timestamp', 'URL'],
                        [['2022-08-16 22:36:41.710000+00:00', 'https://example.org']])

    def write_rows(self, filename, header, rows):
        with (self.exports / filename).open('w', encoding='utf-8', newline='') as stream:
            writer = csv.writer(stream, delimiter='\t')
            writer.writerow(header)
            writer.writerows(rows)

    def test_integrate_success_without_modifying_manifest(self):
        original = self.manifest.read_bytes()
        with redirect_stdout(StringIO()):
            result = cli._run_postprocessing(self.manifest)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['normalized_records'], 1)
        self.assertEqual(result['timeline_events'], 1)
        self.assertEqual(self.manifest.read_bytes(), original)
        self.assertTrue((self.run / 'normalized' / 'forensic_records.db').is_file())
        self.assertTrue((self.run / 'timeline' / 'timeline_events.jsonl').is_file())
        self.assertTrue((self.run / 'postprocessing_status.json').is_file())

    def test_reprocess_updates_existing_directories_without_extra_folders(self):
        with redirect_stdout(StringIO()):
            original = cli._run_postprocessing(self.manifest)
            replay = cli._run_postprocessing(self.manifest, reprocess=True)
        self.assertEqual(replay['status'], 'completed')
        self.assertEqual(replay['timeline_events'], original['timeline_events'])
        self.assertEqual(replay['normalized_output'], original['normalized_output'])
        self.assertEqual(replay['timeline_output'], original['timeline_output'])
        self.assertTrue((self.run / 'normalized' / 'forensic_records.db').is_file())
        self.assertTrue((self.run / 'timeline' / 'timeline.db').is_file())
        self.assertFalse(list(self.run.glob('normalized-reprocess-*')))
        self.assertFalse(list(self.run.glob('timeline-reprocess-*')))
        self.assertFalse(list(self.run.glob('.aurix-reprocess-*')))

    def test_failed_reprocess_preserves_existing_outputs(self):
        from parsers.aleapp_tsv_reader import sha256_file
        with redirect_stdout(StringIO()):
            cli._run_postprocessing(self.manifest)
        original_n = sha256_file(self.run / 'normalized' / 'forensic_records.jsonl')
        original_t = sha256_file(self.run / 'timeline' / 'timeline_events.jsonl')
        old_status = (self.run / 'postprocessing_status.json').read_bytes()
        self.write_rows('Web Visits.tsv', ['Visit Timestamp', 'URL'],
                        [['2022-08-16 22:36:41.710000+00:00','https://example.org','unexpected']])
        with redirect_stdout(StringIO()), self.assertRaisesRegex(cli.PostprocessingError, 'rejected rows'):
            cli._run_postprocessing(self.manifest, reprocess=True)
        self.assertEqual(sha256_file(self.run / 'normalized' / 'forensic_records.jsonl'), original_n)
        self.assertEqual(sha256_file(self.run / 'timeline' / 'timeline_events.jsonl'), original_t)
        self.assertEqual((self.run / 'postprocessing_status.json').read_bytes(), old_status)
        self.assertFalse(list(self.run.glob('.aurix-reprocess-*')))

    def test_incomplete_aleapp_refused(self):
        data = json.loads(self.manifest.read_text(encoding='utf-8'))
        data['analysis']['status'] = 'failed'
        self.manifest.write_text(json.dumps(data), encoding='utf-8')
        with self.assertRaisesRegex(cli.PostprocessingError, 'not completed'):
            cli._run_postprocessing(self.manifest)
        self.assertFalse((self.run / 'normalized').exists())

    def test_bad_tsv_no_timeline_and_status_is_failed(self):
        self.write_rows('Web Visits.tsv', ['Visit Timestamp', 'URL'],
                        [['2022-08-16 22:36:41.710000+00:00', 'https://example.org', 'extra']])
        with redirect_stdout(StringIO()), self.assertRaisesRegex(cli.PostprocessingError, 'rejected rows'):
            cli._run_postprocessing(self.manifest)
        status = json.loads((self.run / 'postprocessing_status.json').read_text(encoding='utf-8'))
        self.assertEqual(status['normalization'], 'completed_with_rejections')
        self.assertEqual(status['timeline'], 'pending')
        self.assertFalse((self.run / 'timeline').exists())

    def test_launcher_usb_unchanged(self):
        with patch(
            "builtins.input",
            side_effect=["1", "yes", str(self.base)]
        ), patch.object(launcher.cli, "main") as called:
            launcher.main()

        arguments = called.call_args.args[0]

        self.assertEqual(arguments[0], "usb")
        self.assertIn("--authorized", arguments)
        self.assertIn("--with-aleapp", arguments)

        self.assertEqual(
            arguments[arguments.index("--workspace") + 1],
            str(self.base)
        )

    def test_launcher_reprocess_does_not_launch_acquisition(self):
        with patch('builtins.input', side_effect=['3', str(self.run), '4', '2', 'REPROCESS', '0', '0']), patch.object(launcher.cli, 'main') as called:
            launcher.main()
        self.assertEqual(called.call_args.args[0], ['reprocess', '--run-dir', str(self.run)])

    def test_automatic_import_invokes_postprocessing_only_after_success(self):
        from types import SimpleNamespace
        with patch.object(cli, 'import_dataset', return_value=self.manifest), \
             patch.object(cli, 'AleappRunner') as fake_runner, \
             patch.object(cli, 'attach_analysis_result'), \
             patch.object(cli, 'verify_candidate_baselines', return_value={
                 'matched': 0, 'changed_or_unavailable': 0}), \
             patch.object(cli, '_run_postprocessing') as post, \
             patch.object(cli, '_run_automatic_image_phase') as images, \
             patch('image_analysis.gemini_cloud.load_configuration', return_value={}), \
             patch('image_analysis.gemini_cloud.require_upload_authorization'):
            fake_runner.return_value.run.return_value = SimpleNamespace(status='completed')
            with redirect_stdout(StringIO()):
                cli.main(['import', '--source', str(self.base), '--workspace', str(self.base),
                          '--case-id', 'CASE-TEST', '--aleapp-path', str(self.manifest)])
            post.assert_called_once_with(self.manifest)
            images.assert_called_once()

    def test_incomplete_integrity_blocks_automatic_postprocessing(self):
        from types import SimpleNamespace
        with patch.object(cli, 'import_dataset', return_value=self.manifest), \
             patch.object(cli, 'AleappRunner') as fake_runner, \
             patch.object(cli, 'attach_analysis_result'), \
             patch.object(cli, 'verify_candidate_baselines', return_value={
                 'matched': 0, 'changed_or_unavailable': 1}), \
             patch.object(cli, '_run_postprocessing') as post, \
             patch.object(cli, '_run_automatic_image_phase') as images, \
             patch('image_analysis.gemini_cloud.load_configuration', return_value={}), \
             patch('image_analysis.gemini_cloud.require_upload_authorization'):
            fake_runner.return_value.run.return_value = SimpleNamespace(status='completed')
            with redirect_stdout(StringIO()), self.assertRaises(SystemExit) as error:
                cli.main(['import', '--source', str(self.base), '--workspace', str(self.base),
                          '--case-id', 'CASE-TEST', '--aleapp-path', str(self.manifest)])
            self.assertEqual(error.exception.code, 1)
            post.assert_not_called()

    def test_cli_reprocess_command(self):
        with redirect_stdout(StringIO()), patch.object(cli, '_run_automatic_image_phase') as gemini:
            cli.main(['reprocess', '--run-dir', str(self.run)])
        gemini.assert_not_called()
        self.assertTrue((self.run / 'timeline' / 'timeline.db').is_file())
        self.assertFalse(list(self.run.glob('timeline-reprocess-*')))


if __name__ == '__main__':
    unittest.main()
