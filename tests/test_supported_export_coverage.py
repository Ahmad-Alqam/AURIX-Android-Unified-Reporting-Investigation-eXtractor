"""ALEAPP export coverage: explicit evidence semantics, no guessed timestamps."""
import unittest

from parsers.artifact_normalizer import normalize_row
from parsers.mapping_registry import mapping_for
from timeline.event_eligibility import evaluate


class TestExpandedCoverage(unittest.TestCase):
    def record(self, filename, payload):
        return normalize_row(
            case_id="CASE-TEST", run_id="run-test", source_export=filename,
            source_sha256="a" * 64, source_row=1, row=payload,
            mapping=mapping_for(filename), parser_version="v2026.4.3"
        ).as_dict()

    def test_magisk_request_is_time_bounded_event_not_inferred_user_action(self):
        filename = "Magisk - Superuser Log.tsv"
        result = self.record(filename, {
            "Request Time": "2026-10-17 19:53:36+00:00", "App Name": "Shell",
            "Package Name": "android.uid.shell:2000", "Command": "/system/bin/sh",
            "Action (as stored)": "2", "Log ID": "1"})
        self.assertEqual(result['category'], 'root_access')
        self.assertEqual(result['event_type'], 'superuser_request_logged')
        self.assertEqual(result['timestamp_status'], 'parsed_utc')
        self.assertEqual(evaluate(result, result['timestamp_field'])[0], 'included')
        self.assertIsNone(result.get('relationship_inferred'))

    def test_browser_history_without_timezone_remains_outside_utc_timeline(self):
        filename = 'Browser Data - History (Mister Skinnylegs).tsv'
        result = self.record(filename, {'visit time': '2026-11-04 16:10:42.482972',
                                        'url': 'https://example.invalid/test'})
        self.assertEqual(result['category'], 'browser_history')
        self.assertEqual(result['timestamp_status'], 'unknown_timezone')
        self.assertEqual(evaluate(result, result['timestamp_field'])[0], 'timestamp_unavailable_or_uncertain')

    def test_digital_wellbeing_event_allowed_with_utc(self):
        filename = 'Samsung Digital Wellbeing.tsv'
        result = self.record(filename, {'Timestamp': '2026-10-17 10:29:27.652000+00:00',
                                        'Package Name':'android', 'Event Type Description':'DEVICE_SHUTDOWN'})
        self.assertEqual(result['category'], 'device_usage')
        self.assertEqual(evaluate(result, result['timestamp_field'])[0], 'included')

    def test_search_term_last_visit_not_search_creation(self):
        result = self.record('Search Terms.tsv', {
            'Last Visit Time':'2026-11-04 11:38:59.843562+00:00',
            'Search Term':'sample', 'URL':'https://example.invalid'})
        reason, rule, _ = evaluate(result, result['timestamp_field'])
        self.assertEqual(reason,'included')
        self.assertEqual(rule.meaning,'recorded_search_term_last_visit_time')
        self.assertTrue(rule.possible_overlap)
        keyword = self.record('Keyword Search Terms.tsv', {
            'Last Visit Time':'2026-11-04 11:38:59.843562+00:00', 'Term':'sample'})
        self.assertEqual(keyword['record_type'],'observation')
        self.assertEqual(evaluate(keyword, keyword['timestamp_field'])[0],'not_event')

    def test_calendar_timestamp_is_labeled_as_schedule_not_activity(self):
        result = self.record('Calendar - Events.tsv', {
            'Event Start Timestamp':'2027-02-22 00:00:00+00:00', 'Title':'Holiday'})
        reason, rule, _ = evaluate(result,result['timestamp_field'])
        self.assertEqual(reason,'included')
        self.assertIn('not_user_activity',rule.meaning)

    def test_installed_app_library_does_not_claim_install_time(self):
        result = self.record('InstalledappsLibrary.tsv', {
            'Purchase Time':'2016-01-14 06:31:54+00:00', 'Doc ID':'test'})
        self.assertEqual(result['category'],'installed_apps')
        self.assertEqual(result['record_type'],'observation')
        self.assertEqual(evaluate(result,result['timestamp_field'])[0],'not_event')

    def test_clipboard_content_not_placed_in_timeline(self):
        result = self.record('Samsung Honeyboard - Clipboard (Live entries).tsv',{
            'Timestamp (UTC)':'2026-10-17 11:15:00+00:00', 'Clipboard Content':'confidential'})
        self.assertEqual(result['category'],'clipboard')
        self.assertEqual(result['record_type'],'observation')
        self.assertEqual(evaluate(result,result['timestamp_field'])[0],'not_event')
        self.assertEqual(result['raw_data']['Clipboard Content'],'confidential')

    def test_unknown_export_remains_observation(self):
        result = self.record('Fictional - Not verified.tsv',{'Timestamp':'2026-10-17 11:15:00+00:00'})
        self.assertEqual(result['category'],'other')
        self.assertEqual(result['record_type'],'observation')


if __name__ == '__main__':
    unittest.main()
