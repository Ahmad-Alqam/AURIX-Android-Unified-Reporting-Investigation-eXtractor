"""Edition 2.0 reporting: escaping, injection hardening, grouping/curation logic, charts, edge cases."""
import base64
from pathlib import Path
import re
import shutil
import unittest

from investigation.pipeline import build
from reporting import charts, insights
from reporting.data import snapshot
from reporting.generator import _template_env, generate_reports
from reporting.pdf_renderer import BrowserPDFError, _validate_self_contained
import test_investigation_phase

ASSETS = Path(__file__).parents[1] / 'reporting' / 'assets'
HOSTILE = '<img src="data:image/png;base64,AAAA" onerror="alert(1)"><script>x()</script> & "q"'


def _render(template, data):
    env = _template_env()
    logo = 'data:image/png;base64,' + base64.b64encode((ASSETS / 'aurix_logo.png').read_bytes()).decode()
    small = 'data:image/png;base64,' + base64.b64encode((ASSETS / 'aurix_logo_small.png').read_bytes()).decode()
    css = (ASSETS / 'aurix_report.css').read_text(encoding='utf-8')
    return env.get_template(template).render(**data, css=css, logo_data_uri=logo, logo_small_uri=small)


class EscapingTests(unittest.TestCase):
    """Evidence text comes from a seized phone: it must never become markup."""

    def setUp(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)
        self.data = snapshot(self.run)

    def test_hostile_evidence_is_escaped_in_both_editions(self):
        d = dict(self.data)
        d['case_id'] = HOSTILE
        d['finding_groups'] = [dict(g, title=HOSTILE, headline=HOSTILE) for g in d['finding_groups']] or [{
            'ref': 'L1', 'kind': 'x', 'title': HOSTILE, 'headline': HOSTILE, 'strength': 's', 'is_ai': False,
            'count': 1, 'rule_id': HOSTILE, 'evidence_ids': [HOSTILE], 'finding_ids': [HOSTILE], 'kind_label': HOSTILE,
            'delta_text': None}]
        d['chronology'] = {'rows': [{'timestamp_utc': '2026-01-01T00:00:00Z', 'application': HOSTILE,
                                     'event_type': HOSTILE, 'preview': HOSTILE, 'source_export': HOSTILE,
                                     'source_row': 1, 'record_id': 'r' * 64, 'basis': 'sample'}],
                           'rule': 'r', 'linked_count': 0, 'sample_count': 1}
        for template in ('technical.html.j2', 'nontechnical.html.j2'):
            html = _render(template, d)
            self.assertNotIn('<script>x()', html)
            self.assertNotIn('onerror="alert(1)"', html)
            self.assertIn('&lt;script&gt;x()', html)
            _validate_self_contained(html)          # escaped markup is inert, so the package still validates

    def test_missing_optional_navigation_links_do_not_break_reports(self):
        # Snapshot-only report previews do not include generator-injected companion links.
        # They must still render for empty cases, safety checks and preview fixtures.
        for template in ('technical.html.j2', 'nontechnical.html.j2'):
            html = _render(template, dict(self.data))
            self.assertNotIn('href=""', html)
            self.assertNotIn('Open image inventory', html)
            self.assertNotIn('Open all accessible acquired and derived images', html)

    def test_companion_navigation_links_render_when_supplied(self):
        d = dict(self.data)
        d['media_index'] = {'href': 'file:///tmp/AURIX_Collected_Images.html',
                            'original_verified': 2, 'derived_verified': 1}
        d['technical_report_link'] = 'file:///tmp/AURIX_Technical_Forensic_Dossier.pdf'
        d['annex_links'] = [{'href': 'file:///tmp/AURIX_All_Finding_References.csv',
                             'title': 'Finding references'}]
        brief = _render('nontechnical.html.j2', d)
        technical = _render('technical.html.j2', d)
        self.assertIn('Open image inventory', brief)
        self.assertIn('Open all accessible acquired and derived images', technical)
        self.assertIn('Open the Technical Forensic Dossier', brief)
        self.assertIn('Finding references', technical)
        _validate_self_contained(brief)
        _validate_self_contained(technical)

    def test_autoescape_is_really_on_for_dot_html_dot_j2_templates(self):
        env = _template_env()
        self.assertTrue(env.autoescape)
        self.assertEqual(env.from_string('{{ v }}').render(v='<b>&</b>'), '&lt;b&gt;&amp;&lt;/b&gt;')

    def test_arabic_previews_get_their_own_bidi_aware_cell(self):
        d = dict(self.data)
        d['chronology'] = {'rows': [{'timestamp_utc': '2026-01-01T00:00:00Z', 'application': 'Snapchat',
                                     'event_type': 'message_sent', 'preview': 'مرحبا بالعالم',
                                     'source_export': 'x.tsv', 'source_row': 3, 'record_id': 'a' * 64,
                                     'basis': 'sample'}], 'rule': 'r', 'linked_count': 0, 'sample_count': 1}
        html = _render('technical.html.j2', d)
        self.assertIn('<span class="bidi" dir="auto">مرحبا بالعالم</span>', html)

    def test_empty_case_renders_without_errors(self):
        d = dict(self.data)
        d.update(finding_groups=[], lead_counts=[], ai_indicators=[], attention=[], observations=[],
                 activity={'bars': [], 'earlier': 0, 'first': None, 'last': None, 'total': 0},
                 time_span={'earliest': None, 'latest': None}, saved_ai=[], media_issues=[], exports=[],
                 chronology={'rows': [], 'rule': 'r', 'linked_count': 0, 'sample_count': 0},
                 rel_summary={'groups': [], 'total_groups': 0, 'hidden_groups': 0, 'by_kind_strength': []},
                 chart_data={'categories': [], 'applications': [], 'rel_kinds': [], 'rel_strengths': [],
                             'timestamps': [], 'timestamp_parts': []})
        for template in ('technical.html.j2', 'nontechnical.html.j2'):
            _validate_self_contained(_render(template, d))


class ValidatorHardeningTests(unittest.TestCase):
    def test_injection_vectors_are_rejected(self):
        for bad in ('<img src="data:image/png;base64,AAAA" onerror="x()">', '<svg onload=x()>',
                    '<a href="javascript:x()">a</a>', '<a href="https://evil.example/x">a</a>'):
            with self.assertRaises(BrowserPDFError, msg=bad):
                _validate_self_contained('<html><body>' + bad + '</body></html>')

    def test_benign_content_and_visible_javascript_text_pass(self):
        _validate_self_contained('<html><body><a href="#summary">s</a>'
                                 '<img src="data:image/png;base64,AAAA"><p>history: javascript:void(0)</p>'
                                 '<svg viewBox="0 0 1 1"><rect width="1" height="1"/></svg></body></html>')


class InsightsTests(unittest.TestCase):
    def test_short_id(self):
        full = 'a' * 64
        self.assertEqual(insights.short_id(full), 'a' * 10 + '…' + 'a' * 4)
        self.assertEqual(insights.short_id('gemini:' + full), 'gemini:' + 'a' * 10 + '…' + 'a' * 4)
        self.assertEqual(insights.short_id('abc'), 'abc')

    def _finding(self, fid, kind, ev, title='t', rule='r', strength='moderate', expl=''):
        return {'finding_id': fid, 'kind': kind, 'title': title, 'rule_id': rule, 'strength': strength,
                'explanation': expl, 'evidence_ids': ev, 'is_ai_generated': kind == 'ai_media_indicator'}

    def test_link_findings_sharing_a_record_merge_and_keep_every_id(self):
        f = [self._finding('f1', 'communication_media_link', ['M', 'A'], expl='recorded times 376 seconds apart'),
             self._finding('f2', 'communication_media_link', ['M', 'B'], expl='recorded times 382 seconds apart'),
             self._finding('f3', 'communication_media_link', ['X', 'Y'])]
        groups = insights.group_findings(f, {'M': 'Discord', 'A': 'Shared', 'B': 'Shared', 'X': 'Q', 'Y': 'Q'})
        self.assertEqual(len(groups), 2)
        big = groups[0]
        self.assertEqual((big['count'], big['anchor'], big['peer_count']), (2, 'M', 2))
        self.assertEqual(big['title'], 'Discord record ↔ 2 file records')
        self.assertEqual(big['delta_text'], '376–382 s apart')
        self.assertEqual(sorted(big['finding_ids']), ['f1', 'f2'])
        self.assertEqual(sorted(big['evidence_ids']), ['A', 'B', 'M'])
        self.assertEqual([g['ref'] for g in groups], ['L1', 'L2'])
        self.assertIn('different pairs may match different URLs', big['headline'])
        # nothing lost
        self.assertEqual(sorted(i for g in groups for i in g['finding_ids']), ['f1', 'f2', 'f3'])

    def test_ai_findings_group_by_label_and_presence(self):
        mk = lambda i, lab, pres: self._finding(i, 'ai_media_indicator', ['gemini:' + i],
                                                title=f'AI media indicator: {lab} ({pres})', strength='unverified')
        groups = insights.group_findings([mk('1', 'handgun', 'real_object_in_scene'),
                                          mk('2', 'handgun', 'real_object_in_scene'),
                                          mk('3', 'handgun', 'depiction_only')])
        self.assertEqual(sorted((g['label'], g['presence'], g['count']) for g in groups),
                         [('handgun', 'depiction_only', 1), ('handgun', 'real_object_in_scene', 2)])
        rows = insights.ai_indicator_table(groups)
        self.assertEqual(sum(r['images'] for r in rows), 3)

    def test_chronology_puts_linked_first_and_skips_noise_in_the_sample(self):
        ev = lambda i, prev: {'record_id': f'r{i:03d}', 'timestamp_utc': f'2026-01-{i:02d}T00:00:00Z', 'preview': prev}
        highlights = [ev(i, '1' if i % 2 else f'event {i}') for i in range(1, 29)]
        linked = [dict(ev(30, 'linked one'), record_id='L1')]
        out = insights.curate_chronology(linked, highlights, spread=5)
        self.assertEqual(out['linked_count'], 1)
        self.assertEqual(out['sample_count'], 5)
        self.assertTrue(all(r['preview'] != '1' for r in out['rows'] if r['basis'] == 'sample'))
        self.assertEqual([r['timestamp_utc'] for r in out['rows']], sorted(r['timestamp_utc'] for r in out['rows']))
        self.assertIn('complete set is in AURIX_All_Highlights.csv', out['rule'])

    def test_attention_items_surface_every_completeness_caveat(self):
        items = insights.attention_items(
            acquisition={'scan_status': 'incomplete', 'warnings': 7, 'post_integrity_status': 'partial_or_changed'},
            image={'status': 'paused_api_error', 'coverage_pct': 79.7, 'remaining': 143},
            timestamp_status=[{'timestamp_status': 'missing', 'count': 5}],
            media_issues=[], saved_ai=[{'index_status': 'stale_after_rebuild'}])
        titles = [i['title'] for i in items]
        self.assertEqual(titles, ['Acquisition scan incomplete', 'Post-analysis integrity requires review',
                                  'Image API limitation', 'Timestamps not placed on the UTC timeline'])
        self.assertEqual(items[2]['title'], 'Image API limitation')
        self.assertEqual(items[2]['level'], 'info')
        self.assertIn('143', items[2]['text'])
        self.assertEqual(insights.attention_items(
            acquisition={'scan_status': 'complete', 'warnings': 0, 'post_integrity_status': 'ok'},
            image={'status': 'completed', 'coverage_pct': 100.0}, timestamp_status=[], media_issues=[], saved_ai=[]), [])

    def test_activity_series_windows_and_zero_fills(self):
        import sqlite3
        con = sqlite3.connect(':memory:')
        con.execute('CREATE TABLE artifacts(timestamp_utc TEXT, investigator_timeline INT, timestamp_status TEXT)')
        rows = [('2021-07-19T00:00:00Z',), ('2026-09-01T00:00:00Z',), ('2026-09-02T00:00:00Z',), ('2026-11-04T00:00:00Z',)]
        con.executemany("INSERT INTO artifacts VALUES(?,1,'parsed_utc')", rows)
        con.execute("INSERT INTO artifacts VALUES('2026-10-01T00:00:00Z',0,'parsed_utc')")   # not in investigator view
        s = insights.activity_series(con, months=4)
        self.assertEqual(s['bars'], [('2026-08', 0), ('2026-09', 2), ('2026-10', 0), ('2026-11', 1)])
        self.assertEqual((s['earlier'], s['first'], s['last']), (1, '2021-07', '2026-11'))

    def test_cover_chips_are_honest(self):
        chips = insights.cover_chips(verification={'sqlite_integrity': 'ok', 'original_normalized_sha256_verified': True},
                                     acquisition={'scan_status': 'incomplete', 'warnings': 7},
                                     image={'coverage_pct': 79.7})
        self.assertEqual(chips[0], ('', 'Index integrity', 'Verified'))
        self.assertEqual(chips[1][0], 'warn')
        self.assertIn('7 warnings', chips[1][2])
        self.assertEqual(chips[2], ('warn', 'Image service coverage', '79.7%'))


class ChartTests(unittest.TestCase):
    def test_labels_are_escaped_and_svg_is_self_contained(self):
        charts_under_test = (
            (charts.hbar([('<b>x</b>&', 5), ('b', 2)]), '&lt;b&gt;x&lt;/b&gt;&amp;'),
            (charts.columns([('2026-01', 3)], earlier=1, label_fn=lambda s: '<u>' + s), '&lt;u&gt;'),
            (charts.stacked([('<i>', 5, 'seg-a'), ('y', 1, 'seg-b')]), '&lt;i&gt;'),
            (charts.meter(3, 4, title='<m>'), '&lt;m&gt;'),
        )
        for svg, escaped in charts_under_test:
            text = str(svg)
            self.assertIn(escaped, text)
            self.assertNotRegex(text, r'<(b|i|u|m)>')
            self.assertNotRegex(text, r'\burl\s*\(')
            self.assertNotRegex(text, r'<(script|image|foreignObject)')
            _validate_self_contained('<html><body>' + text + '</body></html>')

    def test_empty_inputs_return_nothing_and_zero_total_meter_is_safe(self):
        self.assertEqual(str(charts.hbar([])), '')
        self.assertEqual(str(charts.columns([])), '')
        self.assertEqual(str(charts.stacked([('a', 0, 'seg-a')])), '')
        self.assertIn('width="0.0"', str(charts.meter(0, 0)))


class SnapshotContractTests(unittest.TestCase):
    def setUp(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)

    def test_new_fields_exist_and_old_ones_are_untouched(self):
        d = snapshot(self.run)
        self.assertEqual(d['report_version'], '2.2')
        for key in ('finding_groups', 'lead_counts', 'ai_indicators', 'rel_summary', 'activity', 'time_span',
                    'chronology', 'attention', 'observations', 'cover_chips', 'chart_data'):
            self.assertIn(key, d)
        for legacy in ('overview', 'verification', 'timeline_audit', 'findings', 'correlations', 'highlight_events',
                       'categories', 'applications', 'exports', 'timestamp_status', 'image', 'provenance'):
            self.assertIn(legacy, d)
        # grouping never loses a finding
        self.assertEqual(sum(g['count'] for g in d['finding_groups']), len(d['findings']))

    def test_csv_annexes_still_hold_the_full_sets(self):
        out = Path(self.temp.name) / 'r'
        r = generate_reports(self.run, out, fmt='html')
        folder = Path(r['output_directory'])
        for name in ('AURIX_All_Relationships.csv', 'AURIX_All_Highlights.csv', 'AURIX_All_Finding_References.csv'):
            self.assertTrue((folder / name).is_file(), name)


@unittest.skipUnless(shutil.which('chromium') or shutil.which('google-chrome') or shutil.which('msedge')
                     or __import__('os').environ.get('AURIX_BROWSER_PATH'), 'no Chromium/Edge available')
class RealBrowserSmokeTests(unittest.TestCase):
    def test_both_pdfs_render_with_sensible_page_counts(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)
        r = generate_reports(self.run, Path(self.temp.name) / 'pdf', fmt='both')
        folder = Path(r['output_directory'])
        for name, lo, hi in (('AURIX_Investigation_Case_Brief.pdf', 2, 6), ('AURIX_Technical_Forensic_Dossier.pdf', 3, 20)):
            raw = (folder / name).read_bytes()
            self.assertTrue(raw.startswith(b'%PDF'))
            pages = len(re.findall(rb'/Type\s*/Page[^s]', raw))
            self.assertTrue(lo <= pages <= hi, f'{name}: {pages} pages')


if __name__ == '__main__':
    unittest.main()
