"""Timeline focus and main-launcher integration regressions."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import json
import sqlite3
import unittest
from unittest.mock import patch

import main
from investigation import launcher
from investigation.pipeline import build,verify
from investigation.evidence_search import show
from investigation.timeline_views import timeline_events,timeline_audit
from investigation.source_classification import classify,investigator_timeline_decision
from test_investigation_phase import InvestigationPhaseTest,_record,_sha,_dump_json


class FocusRegressionTests(unittest.TestCase):
    def setUp(self):
        InvestigationPhaseTest.setUp(self)

    def test_original_magisk_is_retained_but_suppressed_from_focus(self):
        build(self.run)
        ids=lambda name:{r['record_id'] for r in timeline_events(self.run,view=name)}
        self.assertIn('root-1',ids('original'))
        self.assertNotIn('root-1',ids('investigator'))
        self.assertIn('root-1',ids('comprehensive'))
        result=show(self.run,'root-1')['index']
        self.assertEqual(result['timeline_selection_reason'],'system_telemetry')
        self.assertEqual(result['in_timeline'],1)
        self.assertEqual(result['investigator_timeline'],0)
        audit=timeline_audit(self.run)
        self.assertGreaterEqual(audit['original_timeline_suppressed_from_focus'],1)
        self.assertTrue(audit['source_timeline_unchanged'])
        self.assertEqual(verify(self.run)['timeline_records'],4)

    def test_semantic_user_events_not_automatically_banned(self):
        from investigation.source_classification import Classification
        original=Classification('Android SMS','sms','sms_message',False)
        self.assertEqual(investigator_timeline_decision(original,in_original=True,
           source_export='SMS Messages.tsv',original_category='sms',record_type='event',
           timestamp_status='parsed_utc',timestamp_utc='2022-11-25T14:10:00Z'),
           (True,'upstream_semantic_event'))

    def test_browser_cache_not_represented_as_visit(self):
        from investigation.source_classification import Classification
        original=Classification('Chrome','chromium','web_visit',False)
        included,reason=investigator_timeline_decision(original,in_original=True,
           source_export='Chrome Browser Cache.tsv',original_category='chromium',
           record_type='event',timestamp_status='parsed_utc',
           timestamp_utc='2022-11-25T14:10:00Z')
        self.assertFalse(included)
        self.assertEqual(reason,'technical_cache')

    def test_highlights_exclude_web_visits_but_keep_direct_communications(self):
        from investigation.source_classification import timeline_priority
        self.assertEqual(timeline_priority(event_type='web_visit',selected=True),'medium')
        self.assertEqual(timeline_priority(event_type='message_sent',selected=True),'high')
        self.assertEqual(timeline_priority(event_type='call_record_received',selected=True),'high')
        self.assertEqual(timeline_priority(event_type='media_indexed',selected=True),'high')
        self.assertEqual(timeline_priority(event_type='battery_observation',selected=False),'not_applicable')

    def test_unreliable_time_cannot_enter_focus(self):
        from investigation.source_classification import Classification
        identity=Classification('Threema','communications','message_sent',True)
        active,reason=investigator_timeline_decision(identity,in_original=False,
           source_export='Threema - Messages.tsv',original_category='other',
           record_type='observation',timestamp_status='unknown_timezone',timestamp_utc=None)
        self.assertFalse(active)
        self.assertEqual(reason,'timestamp_unavailable')

    def test_new_case_autobuild_then_verify_and_do_not_touch_sources(self):
        from investigation.launcher import auto_build_new_case
        # The setup case has no manifest (it's not needed for raw build tests).
        manifest=self.run/'manifest.json'
        _dump_json(manifest, {'case_id':'CASE-TEST','run_id':'run-test'})
        norm=self.run/'normalized/forensic_records.jsonl'
        before=(_sha(norm),_sha(self.run/'timeline/timeline.db'),
                _sha(self.run/'image-auto-gemini/findings.jsonl'))
        built=auto_build_new_case(self.run.parent.parent,'CASE-TEST')
        self.assertEqual(built,self.run)
        self.assertEqual(verify(self.run)['normalized_records'],5)
        self.assertEqual(before,(_sha(norm),_sha(self.run/'timeline/timeline.db'),
                                _sha(self.run/'image-auto-gemini/findings.jsonl')))
        self.assertIsNone(auto_build_new_case(self.run.parent.parent,'CASE-TEST',{'run-test'}))

    def test_main_option_three_opens_case_workspace_without_acquisition(self):
        with patch('builtins.input',side_effect=['3']), \
             patch.object(main,'open_case_workspace') as investigate, \
             patch.object(main.cli,'main') as acquisition:
            main.main()
        investigate.assert_called_once_with()
        acquisition.assert_not_called()

    def test_main_exit_four_never_acquires(self):
        with patch('builtins.input',side_effect=['4']), patch.object(main.cli,'main') as acquisition:
            main.main()
        acquisition.assert_not_called()

    def test_main_offline_index_on_successful_new_case(self):
        from unittest.mock import Mock
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            workspace=Path(d)
            case_id='AURIX-20261109-123456'
            def fake_cli(args):
                run=workspace/case_id/'run-okay'
                run.mkdir(parents=True)
                _dump_json(run/'manifest.json', {'case_id':case_id,'run_id':'run-okay'})
                (run/'normalized').mkdir()
                (run/'normalized'/'forensic_records.jsonl').write_text('',encoding='utf-8')
            with patch('builtins.input',side_effect=['1','yes',str(workspace)]), \
                 patch.object(main.cli,'main',side_effect=fake_cli) as cli_mock, \
                 patch('main.datetime') as time, \
                 patch('investigation.launcher.auto_build_new_case') as build_mock:
                time.now.return_value.strftime.return_value=case_id
                main.main()
            cli_mock.assert_called_once()
            build_mock.assert_called_once_with(workspace,case_id,set())

    def test_ai_upload_needs_explicit_yes_even_when_menu_selected(self):
        with patch('builtins.input',side_effect=['2','Threema','What happened?','','no']), \
             patch.object(launcher,'analyze') as cloud:
            launcher._ai_menu(self.run)
        cloud.assert_not_called()

if __name__=='__main__':unittest.main()
