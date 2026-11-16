"""Regressions for AURIX's print-ready, source-linked dual report templates (edition 2.0)."""
from pathlib import Path
import unittest

from investigation.pipeline import build
from reporting.generator import generate_reports
import test_investigation_phase

TEMPLATES = Path(__file__).parents[1] / 'reporting' / 'templates'


class FinalReportLayoutTests(unittest.TestCase):
    def setUp(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)
        self.out = Path(self.temp.name) / 'v20-reports'

    def _html(self, name):
        result = generate_reports(self.run, self.out, fmt='html')
        return (Path(result['output_directory']) / name).read_text(encoding='utf-8')

    def test_brief_is_plain_language_and_does_not_repeat_lead_types(self):
        html = self._html('AURIX_Investigation_Case_Brief.html')
        for phrase in ('What the recovered messages say', 'Documented evidence connections',
                       'Assessment of the recorded sequence', 'Conclusions supported by the records',
                       'Limits of interpretation'):
            self.assertIn(phrase, html)
        for unwanted in ('A plain-English overview', 'Clear-language edition',
                         'Possible storyline', 'confirmed plot'):
            self.assertNotIn(unwanted, html)
        # one card per lead kind: each plain-language kind title appears at most once
        for title in ('Messages and stored files that share a link',
                      'The same link appears in different applications',
                      'Visual media selected for review'):
            self.assertLessEqual(html.count('<h3>' + title + '</h3>'), 1)
        # raw snake_case rule/type identifiers are not shown to non-technical readers
        for raw in ('communication_media_link', 'cross_app_link', 'ai_media_indicator'):
            self.assertNotIn(raw, html)

    def test_technical_puts_findings_before_inventory_and_groups_relationships(self):
        html = self._html('AURIX_Technical_Forensic_Dossier.html')
        ids = ('summary', 'leads', 'relationships', 'timeline', 'inventory', 'limits')
        order = [html.index('id="%s"' % i) for i in ids]
        self.assertEqual(order, sorted(order), 'sections must run conclusions-first')
        for phrase in ('Grouped relationships', 'AURIX_All_Relationships.csv', 'AURIX_All_Finding_References.csv',
                       'Lead evidence register', 'Selected chronology', 'Examination process and evidence hierarchy',
                       'Technical report'):
            self.assertIn(phrase, html)
        # full IDs live in the complete annex; the dossier provides a compact cross-reference.
        self.assertIn('complete, untruncated finding IDs', html)
        self.assertIn('AURIX_All', (TEMPLATES / 'technical.html.j2').read_text(encoding='utf-8'))

    def test_stylesheet_carries_the_print_contract(self):
        css = (Path(__file__).parents[1] / 'reporting' / 'assets' / 'aurix_report.css').read_text(encoding='utf-8')
        for rule in ('.shell>thead{display:table-header-group}', '.tbl thead{display:table-header-group}',
                     'break-inside:avoid', '@page :first{margin:0', 'counter(pages)'):
            self.assertIn(rule, css)


if __name__ == '__main__':
    unittest.main()
