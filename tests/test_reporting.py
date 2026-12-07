"""Reporting regression tests: source integrity, separated views and no cloud calls."""
from __future__ import annotations
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import main
from investigation.pipeline import build
from investigation.evidence_index import file_sha256
from reporting import generate_reports, ReportError
from reporting.generator import verify_report_package
import test_investigation_phase


class ReportingTests(unittest.TestCase):
    def setUp(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)
        self.out=Path(self.temp.name)/'AURIX_Reports'

    def test_two_editions_and_all_annexes_no_source_mutation(self):
        norm=self.run/'normalized/forensic_records.jsonl'
        idx=self.run/'investigation/investigation.db'
        before=(file_sha256(norm),file_sha256(idx))
        result=generate_reports(self.run,self.out,fmt='html')
        self.assertEqual(result['status'],'completed')
        report=Path(result['output_directory'])
        self.assertTrue((report/'AURIX_Technical_Forensic_Dossier.html').is_file())
        self.assertTrue((report/'AURIX_Investigation_Case_Brief.html').is_file())
        technical=(report/'AURIX_Technical_Forensic_Dossier.html').read_text(encoding='utf-8')
        brief=(report/'AURIX_Investigation_Case_Brief.html').read_text(encoding='utf-8')
        self.assertIn('Technical report',technical)
        self.assertIn('CASE-TEST',technical)
        self.assertIn('evidence hierarchy',technical)
        self.assertIn('Assessment of the recorded sequence',brief)
        self.assertIn('What the recovered messages say',brief)
        self.assertIn('Limits of interpretation',brief)
        self.assertNotIn('source_export_sha256',brief)
        self.assertEqual(verify_report_package(report)['status'],'verified')
        self.assertEqual((file_sha256(norm),file_sha256(idx)),before)
        self.assertTrue((report/'AURIX_Collected_Images.html').is_file())
        self.assertIn('Open image inventory',brief)
        self.assertTrue((report/'AURIX_All_Highlights.csv').is_file())
        self.assertTrue((report/'AURIX_All_Relationships.csv').is_file())
        self.assertTrue((report/'AURIX_All_Finding_References.csv').is_file())

    def test_source_mutation_blocks_reporting(self):
        norm=self.run/'normalized/forensic_records.jsonl'
        with norm.open('a',encoding='utf-8') as f:f.write('{}\n')
        with self.assertRaises(ReportError):
            generate_reports(self.run,self.out,fmt='html')
        self.assertFalse(self.out.exists())

    def test_output_inside_case_rejected(self):
        with self.assertRaisesRegex(ReportError,'outside'):
            generate_reports(self.run,self.run/'reports',fmt='html')

    def test_report_tamper_detected(self):
        result=generate_reports(self.run,self.out,fmt='html')
        folder=Path(result['output_directory'])
        with (folder/'AURIX_Investigation_Case_Brief.html').open('a') as f:f.write('modified')
        with self.assertRaisesRegex(ReportError,'changed'):
            verify_report_package(folder)

    def test_template_escapes_html_in_evidence(self):
        from reporting.data import safe_preview
        self.assertEqual(safe_preview('https://example.com/a?token=abc'), 'https://example.com/a')
        self.assertIn('[REDACTED]',safe_preview('password=secret-text'))

    def test_reporting_is_automatic_after_successful_new_case_index(self):
        # Reporting follows the verified index; it is not a separate menu item.
        reports_root = self.run / 'reporting'
        fake = {'output_directory':str(self.out),
                'generated_files':['AURIX_Technical_Forensic_Dossier.pdf',
                                   'AURIX_Investigation_Case_Brief.pdf']}
        with patch('builtins.input', side_effect=['1','yes',str(self.run.parent.parent)]), \
             patch.object(main.cli,'main') as acquisition, \
             patch('main.datetime') as clock, \
             patch('investigation.launcher.auto_build_new_case',return_value=self.run) as indexing, \
             patch('reporting.generate_reports',return_value=fake) as gen, \
             redirect_stdout(StringIO()):
            clock.now.return_value.strftime.return_value='CASE-TEST'
            main.main()
        acquisition.assert_called_once()
        indexing.assert_called_once()
        gen.assert_called_once_with(self.run,reports_root,fmt='both')

    def test_no_report_if_index_not_built(self):
        with patch('builtins.input', side_effect=['1','yes',str(self.run.parent.parent)]), \
             patch.object(main.cli,'main'), \
             patch('main.datetime') as clock, \
             patch('investigation.launcher.auto_build_new_case',return_value=None), \
             patch('reporting.generate_reports') as gen, \
             redirect_stdout(StringIO()):
            clock.now.return_value.strftime.return_value='CASE-TEST'
            main.main()
        gen.assert_not_called()

    def test_report_failure_does_not_invalidate_finished_case(self):
        with patch('reporting.generate_reports',side_effect=ReportError('browser unavailable')), \
             redirect_stdout(StringIO()) as output:
            main._generate_reports_after_index(self.run)
        self.assertIn('browser unavailable',output.getvalue())
        self.assertTrue((self.run/'investigation/investigation.db').is_file())

    def test_resume_after_reindex_regenerates_reports(self):
        manifest={'case_id':'CASE-TEST','run_id':'run-test','source_type':'rooted_usb'}
        (self.run/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
        with patch('builtins.input',side_effect=[str(self.run),'3','0']), \
             patch.object(main.cli,'main') as image_resume, \
             patch('investigation.launcher.build_verified_index') as indexing, \
             patch('reporting.generate_reports',return_value={
                 'output_directory':str(self.out),'generated_files':[]}) as gen, \
             redirect_stdout(StringIO()):
            main.open_case_workspace()
        image_resume.assert_called_once()
        indexing.assert_called_once_with(self.run)
        gen.assert_called_once_with(self.run,self.run/'reporting',fmt='both')

    def test_maintenance_rebuild_regenerates_reports_without_new_menu(self):
        with patch('builtins.input',side_effect=['1','0']), \
             patch('investigation.launcher.build_verified_index') as index, \
             patch('reporting.generate_reports',return_value={
                 'output_directory':str(self.out),'generated_files':[]}) as report, \
             redirect_stdout(StringIO()):
            main._case_maintenance(self.run)
        index.assert_called_once_with(self.run)
        report.assert_called_once_with(self.run,self.run/'reporting',fmt='both')

    def test_viewing_saved_gallery_does_not_generate_reports(self):
        with patch.object(main.cli,'main') as image_gallery, \
             patch('reporting.generate_reports') as report, redirect_stdout(StringIO()):
            main._image_action(self.run,{'source_type':'rooted_usb'},resume=False)
        image_gallery.assert_called_once_with(['resume-image','--run-dir',str(self.run),'--report-only'])
        report.assert_not_called()

    def test_annex_closes_sqlite_read_handle(self):
        # sqlite3.Connection.__exit__ only commits/rolls back; it does NOT close.
        # Windows refuses to delete temporary investigation.db if still open.
        import sqlite3
        from reporting.generator import _annex
        from unittest.mock import patch
        closed=[]
        real_connect=sqlite3.connect
        class TrackedConnection(sqlite3.Connection):
            def close(self):
                closed.append(True)
                return super().close()
        dest=Path(self.temp.name)/'annex-check'
        dest.mkdir()
        def tracked_connect(*args, **kwargs):
            return real_connect(*args, factory=TrackedConnection, **kwargs)
        with patch('reporting.generator.sqlite3.connect', side_effect=tracked_connect):
            _annex(self.run, dest)
        self.assertEqual(closed, [True])

    def test_csv_formula_injection_defused(self):
        from reporting.generator import _safe_csv
        self.assertTrue(_safe_csv('=WEBSERVICE("bad")').startswith("'="))


if __name__=='__main__':unittest.main()
