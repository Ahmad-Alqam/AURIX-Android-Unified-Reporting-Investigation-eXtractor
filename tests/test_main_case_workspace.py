"""The four-option AURIX launcher and non-destructive saved-case workspace."""
from __future__ import annotations

from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main


class MainCaseWorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.case = Path(self.temp.name) / 'CASE-1' / 'run-1'
        self.case.mkdir(parents=True)
        self.manifest = {'case_id': 'CASE-1', 'run_id': 'run-1', 'source_type': 'rooted_usb'}
        self._write_manifest()

    def _write_manifest(self):
        (self.case / 'manifest.json').write_text(json.dumps(self.manifest), encoding='utf-8')

    def test_main_menu_only_four_actions(self):
        output = StringIO()
        with redirect_stdout(output), patch('builtins.input', return_value='4'), \
             patch.object(main.cli, 'main') as acquisition:
            main.main()
        text = output.getvalue()
        self.assertIn('1. Acquire from Android Device', text)
        self.assertIn('2. Analyze Existing Extraction', text)
        self.assertIn('3. Open / Resume Existing Case', text)
        self.assertIn('4. Exit', text)
        self.assertNotIn('5. ', text)
        self.assertNotIn('6. ', text)
        acquisition.assert_not_called()

    def test_case_investigation_passes_run_without_reasking(self):
        with patch('builtins.input', side_effect=[str(self.case), '1', '0']), \
             patch('investigation.launcher.open_investigation') as investigate, \
             patch.object(main.cli, 'main') as acquisition:
            main.open_case_workspace()
        investigate.assert_called_once_with(self.case)
        acquisition.assert_not_called()

    def test_gallery_offline_requires_source_for_import(self):
        self.manifest['source_type'] = 'imported_directory'
        self._write_manifest()
        original = Path(self.temp.name) / 'source'
        original.mkdir()
        with patch('builtins.input', side_effect=[str(self.case), '2', str(original), '0']), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        self.assertEqual(cli.call_args.args[0],
                         ['resume-image', '--run-dir', str(self.case),
                          '--evidence-root', str(original), '--report-only'])

    def test_gallery_offline_rooted_usb_does_not_need_source(self):
        with patch('builtins.input', side_effect=[str(self.case), '2', '0']), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        self.assertEqual(cli.call_args.args[0],
                         ['resume-image', '--run-dir', str(self.case), '--report-only'])

    def test_resume_rooted_usb_does_not_reacquire_phone(self):
        with patch('builtins.input', side_effect=[str(self.case), '3', '0']), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        self.assertEqual(cli.call_args.args[0], ['resume-image', '--run-dir', str(self.case)])

    def test_resume_import_requires_existing_source(self):
        self.manifest['source_type'] = 'imported_directory'
        self._write_manifest()
        with patch('builtins.input', side_effect=[str(self.case), '3', '', '0']), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        cli.assert_not_called()
        source = Path(self.temp.name) / 'source'
        source.mkdir()
        with patch('builtins.input', side_effect=[str(self.case), '3', str(source), '0']), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        self.assertEqual(cli.call_args.args[0], ['resume-image', '--run-dir', str(self.case),
                          '--evidence-root', str(source)])

    def test_resume_reindexes_only_after_completed_image_stage(self):
        norm = self.case / 'normalized' / 'forensic_records.jsonl'
        norm.parent.mkdir()
        norm.write_text('', encoding='utf-8')
        with patch('builtins.input', side_effect=[str(self.case), '3', '0']), \
             patch.object(main.cli, 'main'), \
             patch('investigation.launcher.build_verified_index') as build:
            main.open_case_workspace()
        build.assert_called_once_with(self.case)
        with patch('builtins.input', side_effect=[str(self.case), '3']), \
             patch.object(main.cli, 'main', side_effect=RuntimeError('stage failed')), \
             patch('investigation.launcher.build_verified_index') as build:
            with self.assertRaisesRegex(RuntimeError, 'stage failed'):
                main.open_case_workspace()
        build.assert_not_called()

    def test_advanced_reprocess_requires_explicit_confirmation(self):
        with patch('builtins.input', side_effect=[str(self.case), '4', '2', 'no', '0', '0']), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        cli.assert_not_called()
        with patch('builtins.input', side_effect=[str(self.case), '4', '2', 'REPROCESS', '0', '0']), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        cli.assert_called_once_with(['reprocess', '--run-dir', str(self.case)])

    def test_advanced_index_rebuild_is_explicit(self):
        with patch('builtins.input', side_effect=[str(self.case), '4', '1', '0', '0']), \
             patch('investigation.launcher.build_verified_index') as build, \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        build.assert_called_once_with(self.case)
        cli.assert_not_called()

    def test_invalid_run_manifest_never_calls_processing(self):
        (self.case / 'manifest.json').write_text('{}broken', encoding='utf-8')
        with patch('builtins.input', side_effect=[str(self.case)]), \
             patch.object(main.cli, 'main') as cli, \
             patch('investigation.launcher.open_investigation') as investigate:
            main.open_case_workspace()
        cli.assert_not_called()
        investigate.assert_not_called()
        self.manifest['run_id'] = 'run-wrong'
        self._write_manifest()
        with patch('builtins.input', side_effect=[str(self.case)]), \
             patch.object(main.cli, 'main') as cli:
            main.open_case_workspace()
        cli.assert_not_called()

    def test_invalid_home_choice_does_not_collect(self):
        with patch('builtins.input', return_value='5'), \
             patch.object(main.cli, 'main') as cli:
            main.main()
        cli.assert_not_called()


if __name__ == '__main__':
    unittest.main()
