"""AURIX browser PDF renderer regression tests (no real browser needed)."""
from __future__ import annotations

import base64
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from reporting.generator import ReportError, generate_reports, verify_report_package
from reporting.pdf_renderer import (
    BrowserPDFError, _find_browser, _validate_self_contained, render_pdf_from_html,
)
from investigation.pipeline import build
import test_investigation_phase


class BrowserPDFTests(unittest.TestCase):
    def setUp(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)
        self.out = Path(self.temp.name) / 'reports'

    def test_logo_is_embedded_in_both_html_editions(self):
        result = generate_reports(self.run, self.out, fmt='html')
        target = Path(result['output_directory'])
        from reporting import generator
        expected = (Path(generator.__file__).parent / 'assets' / 'aurix_logo.png').read_bytes()
        for name in ('AURIX_Technical_Forensic_Dossier', 'AURIX_Investigation_Case_Brief'):
            html = (target / (name + '.html')).read_text(encoding='utf-8')
            match = re.search(r'src="data:image/png;base64,([A-Za-z0-9+/=]+)"', html)
            self.assertIsNotNone(match)
            self.assertEqual(base64.b64decode(match.group(1)), expected)
            self.assertIn('class="cover"', html)
        self.assertEqual(verify_report_package(target)['status'], 'verified')

    def test_browser_printer_keeps_full_html_css(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            html = root / 'test.html'
            html.write_text('<html><head><style>.cover{background:linear-gradient(#000,#047)}</style></head>'
                            '<body><h1>مرحبا AURIX</h1></body></html>', encoding='utf-8')
            pdf = root / 'test.pdf'
            calls = []
            def subprocess_print(command, **kwargs):
                calls.append((command, kwargs))
                path = Path(next(arg[len('--print-to-pdf='):] for arg in command if arg.startswith('--print-to-pdf=')))
                path.write_bytes(b'%PDF-1.4\n' + b'Fake contents\n' * 100 + b'%%EOF')
                return subprocess.CompletedProcess(command, 0, '', '')
            with patch('reporting.pdf_renderer._find_browser', return_value=Path('C:/Program Files/Microsoft/Edge/Application/msedge.exe')), \
                 patch('reporting.pdf_renderer.subprocess.run', side_effect=subprocess_print):
                render_pdf_from_html(html, pdf)
            self.assertEqual(len(calls), 1)
            command, kwargs = calls[0]
            self.assertIn('--headless=new', command)
            self.assertIn('--disable-background-networking', command)
            self.assertIn('--no-pdf-header-footer', command)
            self.assertTrue(command[-1].startswith('file:///'))
            self.assertFalse(kwargs['shell'])
            self.assertTrue(pdf.is_file())
            self.assertIn('linear-gradient', html.read_text('utf-8'))
            self.assertIn('مرحبا', html.read_text('utf-8'))

    def test_invalid_resource_rejected_without_launching_browser(self):
        with tempfile.TemporaryDirectory() as folder:
            html = Path(folder) / 'test.html'
            html.write_text('<html><body><img src="https://example.com/spy.png"></body></html>')
            with patch('reporting.pdf_renderer._find_browser') as find:
                with self.assertRaisesRegex(BrowserPDFError, 'non-embedded'):
                    render_pdf_from_html(html, Path(folder) / 'out.pdf')
                find.assert_not_called()
        for text in ('<script>alert(1)</script>', '<link rel="stylesheet" href="https://example.com/x.css">',
                     '<style>body{background:url(https://example.com/a)}</style>'):
            with self.assertRaises(BrowserPDFError):
                _validate_self_contained('<html>' + text + '</html>')
        # Evidence containing the *literal string* "url(" is not itself a CSS fetch.
        _validate_self_contained('<html><body>Evidence said: url(foo)</body></html>')

    def test_missing_browser_has_clear_html_fallback(self):
        with tempfile.TemporaryDirectory() as folder:
            html = Path(folder)/'test.html'
            html.write_text('<html><body>AURIX</body></html>')
            with patch('reporting.pdf_renderer._find_browser', return_value=None):
                with self.assertRaisesRegex(BrowserPDFError, '--format html'):
                    render_pdf_from_html(html, Path(folder)/'test.pdf')

    def test_failed_browser_print_discards_pdf(self):
        with tempfile.TemporaryDirectory() as folder:
            html = Path(folder)/'test.html'
            html.write_text('<html><body>AURIX</body></html>')
            pdf = Path(folder)/'test.pdf'
            def bad_command(command, **kwargs):
                pdf.write_bytes(b'partial')
                return subprocess.CompletedProcess(command, 1, '', 'Print failed')
            with patch('reporting.pdf_renderer._find_browser', return_value=Path('browser')), \
                 patch('reporting.pdf_renderer.subprocess.run', side_effect=bad_command):
                with self.assertRaisesRegex(BrowserPDFError, 'Print failed'):
                    render_pdf_from_html(html, pdf)
            self.assertFalse(pdf.exists())

    def test_two_pdfs_use_browser_and_keep_source_unchanged(self):
        from investigation.evidence_index import file_sha256
        norm = self.run / 'normalized' / 'forensic_records.jsonl'
        before = file_sha256(norm)
        events=[]
        def fake_browser(html, pdf):
            html_text=html.read_text(encoding='utf-8')
            self.assertIn('data:image/png;base64,',html_text)
            self.assertIn('class="cover"',html_text)
            events.append(Path(pdf).name)
            Path(pdf).write_bytes(b'%PDF-1.4\n' + b'good mocked report\n'*90 + b'%%EOF')
        with patch('reporting.pdf_renderer.render_pdf_from_html', side_effect=fake_browser):
            result=generate_reports(self.run,self.out,fmt='both')
        self.assertEqual(len(events), 2)
        self.assertEqual(result['network_requests'], 0)
        self.assertEqual(file_sha256(norm), before)
        self.assertEqual(verify_report_package(result['output_directory'])['status'],'verified')

    def test_failing_browser_removes_incomplete_report_package(self):
        with patch('reporting.pdf_renderer.render_pdf_from_html', side_effect=BrowserPDFError('fake failure')):
            with self.assertRaisesRegex(ReportError,'PDF rendering failed'):
                generate_reports(self.run,self.out,fmt='both')
        self.assertFalse(list(self.out.rglob('AURIX_Report_Manifest.json')))


if __name__ == '__main__':
    unittest.main()
