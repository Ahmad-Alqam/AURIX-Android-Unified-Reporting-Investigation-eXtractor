"""A4 report typography, cover and running-header regressions (edition 2.0)."""
from pathlib import Path
import re
import unittest

from reporting.generator import generate_reports
from investigation.pipeline import build
import test_investigation_phase


class PrintLayoutTests(unittest.TestCase):
    def setUp(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)
        self.out = Path(self.temp.name) / 'reports'

    def test_dual_report_is_typeset_a4_with_cover_and_running_header(self):
        result = generate_reports(self.run, self.out, fmt='html')
        folder = Path(result['output_directory'])
        for name, doc_title in (('AURIX_Investigation_Case_Brief.html', 'Investigation Case Brief'),
                                ('AURIX_Technical_Forensic_Dossier.html', 'Digital Forensic Investigation Report')):
            html = (folder / name).read_text(encoding='utf-8')
            self.assertIn('size:A4', html)
            self.assertIn('@page :first{margin:0', html)
            self.assertIn('class="cover"', html)
            self.assertIn('Document control', html)
            self.assertIn('Restricted', html)
            self.assertIn('Page " counter(page) " of " counter(pages)', html)
            # running header is the table <thead> (repeats on every printed page, hidden on the cover)
            self.assertTrue(re.search(r'<table class="shell"><thead>.*?class="run".*?</thead>', html, re.S))
            self.assertIn(doc_title, html)
            self.assertIn('data:image/png;base64,', html)
            # the full logo is the first image (cover); the compact header mark follows
            imgs = re.findall(r'<img [^>]*src="data:image/png;base64,', html)
            self.assertGreaterEqual(len(imgs), 2)

    def test_no_external_resources_or_gradients_in_embedded_css(self):
        result = generate_reports(self.run, self.out, fmt='html')
        html = (Path(result['output_directory']) / 'AURIX_Technical_Forensic_Dossier.html').read_text(encoding='utf-8')
        style = ''.join(re.findall(r'<style>(.*?)</style>', html, re.S))
        self.assertNotRegex(style, r'\burl\s*\(')
        self.assertNotIn('@import', style)
        self.assertNotIn('gradient', style)


if __name__ == '__main__':
    unittest.main()
