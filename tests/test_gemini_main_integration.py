"""Offline integration tests: opt-in Gemini cloud + full ALEAPP launcher + resume."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image

import main
from image_analysis.gemini_cloud import MODEL, validate_prediction, GeminiValidationError, GeminiAPIError
from image_analysis.gemini_stage import run_gemini_stage, _priority


class GeminiIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / 'extraction'
        self.source.mkdir()
        self.run = self.base / 'CASE-1' / 'run-1'
        self.run.mkdir(parents=True)
        records = []
        for i in range(3):
            name = f'camera/{i}.png'
            target = self.source / name
            target.parent.mkdir(exist_ok=True)
            Image.new('RGB', (24, 24), (40 * i, 4, 230)).save(target)
            data = target.read_bytes()
            records.append({'source_path': name, 'size_bytes': len(data),
                            'sha256': hashlib.sha256(data).hexdigest(),
                            'status': 'hashed_baseline'})
        manifest = {'case_id': 'CASE-1', 'run_id': 'run-1',
                    'source_type': 'imported_directory', 'records': records}
        (self.run / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        self.config = {'model': MODEL, 'key': 'fake-not-a-real-key', 'enabled': True,
                       'authorized': True, 'free_confirmed': True,
                       'timeout': 20}
        self.prediction = {'scene_type': 'photo', 'detections': [], 'notes': 'No target'}

    def test_full_scope_is_default_without_submenu(self):
        with patch('builtins.input', side_effect=['2', str(self.source), 'yes', str(self.base / 'workspace')]), \
             patch.object(main.cli, 'main') as cli:
            main.main()
        args = cli.call_args.args[0]
        self.assertEqual(args[0], 'import')
        self.assertEqual(args[args.index('--aleapp-input-mode')+1], 'full')
        self.assertIn('--scope', args)
        self.assertNotIn('--image-provider', args)
        self.assertNotIn('--aleapp-categories', args)

    def test_cloud_stage_no_artificial_pause_or_sleep_and_resume(self):
        with patch('image_analysis.gemini_stage.infer', return_value=self.prediction) as api, \
             patch('image_analysis.gemini_stage.time.sleep', side_effect=AssertionError('No intentional sleeps')):
            first = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        self.assertEqual(first['status'], 'completed')
        self.assertEqual(first['processed_records'], 3)
        self.assertEqual(api.call_count, 3)
        self.assertTrue(Path(first['gallery']).is_file())
        self.assertEqual(first['remaining_records'], 0)
        self.assertFalse((self.run/'image-auto-gemini'/'investigator_review.csv').exists())
        with patch('image_analysis.gemini_stage.infer', side_effect=AssertionError('No duplicate API calls')):
            second = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        self.assertEqual(second['status'], 'completed')
        self.assertEqual(second['processed_records'], 3)
        self.assertFalse((self.run/'aleapp-report').exists())
        rows = (self.run / 'image-auto-gemini' / 'findings.jsonl').read_text(encoding='utf-8').splitlines()
        self.assertEqual(len(rows), 3)
        self.assertNotIn(self.config['key'], (self.run/'image-auto-gemini'/'summary.json').read_text())

    def test_keyboard_interrupt_retains_first_result_and_gallery(self):
        config = self.config
        with patch('image_analysis.gemini_stage.infer', side_effect=[self.prediction, KeyboardInterrupt]), \
             patch('image_analysis.gemini_stage.time.sleep'):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=config)
        self.assertEqual(result['status'], 'interrupted')
        self.assertEqual(result['processed_records'], 1)
        self.assertTrue(Path(result['gallery']).is_file())
        self.assertEqual(len((self.run / 'image-auto-gemini' / 'findings.jsonl').read_text().splitlines()), 1)

    def test_http_429_pauses_and_preserves_finished_results(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=[
                self.prediction, GeminiAPIError('Gemini HTTP 429', status_code=429, daily_quota_exhausted=True)]), \
             patch('image_analysis.gemini_stage.time.sleep', side_effect=AssertionError('No sleep for daily quota')):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                                      config=self.config)
        self.assertEqual(result['status'], 'paused_api_error')
        self.assertEqual(result['processed_records'], 1)
        self.assertTrue(Path(result['gallery']).is_file())

    def test_transient_429_auto_retries_and_saves_three(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=[
                GeminiAPIError('Gemini HTTP 429', status_code=429, retry_after_seconds=22),
                self.prediction, self.prediction, self.prediction]) as api, \
             patch('image_analysis.gemini_stage.time.sleep') as sleeper:
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                                      config=self.config)
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['processed_records'], 3)
        self.assertEqual(result['api_requests_this_session'], 4)
        self.assertEqual(api.call_count, 4)
        sleeper.assert_called_once_with(22)
        with patch('image_analysis.gemini_stage.infer', side_effect=AssertionError('Duplicate upload')):
            again = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        self.assertEqual(again['processed_records'], 3)

    def test_provider_retry_after_above_cap_stops_without_violation(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=GeminiAPIError(
                'Gemini HTTP 429', status_code=429, retry_after_seconds=7200)) as api, \
             patch('image_analysis.gemini_stage.time.sleep', side_effect=AssertionError('No unsafe wait')):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        self.assertEqual(api.call_count, 1)
        self.assertEqual(result['status'], 'paused_api_error')

    def test_ctrl_c_during_retry_keeps_outputs(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=[
                self.prediction, GeminiAPIError('Gemini HTTP 429', status_code=429)]) as api, \
             patch('image_analysis.gemini_stage.time.sleep', side_effect=KeyboardInterrupt):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                                      config=self.config)
        self.assertEqual(api.call_count, 2)
        self.assertEqual(result['status'], 'interrupted')
        self.assertEqual(result['processed_records'], 1)
        self.assertTrue(Path(result['gallery']).exists())

    def test_daily_quota_does_not_wait(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=GeminiAPIError(
                'Gemini HTTP 429', status_code=429, daily_quota_exhausted=True)) as api, \
             patch('image_analysis.gemini_stage.time.sleep', side_effect=AssertionError('Daily limit should stop')):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        self.assertEqual(result['status'], 'paused_api_error')
        self.assertEqual(api.call_count, 1)

    def test_quota_hint_parser_does_not_return_sensitive_response(self):
        from image_analysis.gemini_cloud import _error_quota_hints, _retry_after_header
        data = {'error': {'message': 'Quota exceeded', 'details': [
            {'@type': 'type.googleapis.com/google.rpc.QuotaFailure', 'violations': [
                {'quotaId': 'GenerateRequestsPerDayPerProjectPerModel-FreeTier'}]},
            {'@type': 'type.googleapis.com/google.rpc.RetryInfo', 'retryDelay': '45s'}]}}
        self.assertEqual(_error_quota_hints(json.dumps(data).encode('utf-8')), (True, 45.0))
        self.assertEqual(_retry_after_header('33'), 33.0)
        self.assertIsNone(_retry_after_header('garbage'))
        self.assertEqual(_error_quota_hints(b'not JSON'), (False, None))

    def test_http_error_propagates_retry_hints_without_raw_body(self):
        import io
        import urllib.error
        from image_analysis.gemini_cloud import infer
        err = urllib.error.HTTPError('https://example.invalid', 429, 'Too Many Requests',
                                      {'Retry-After': '35'}, io.BytesIO(json.dumps({
                                          'error': {'message': 'Sensitive-response-untrusted',
                                                    'details': [{'retryDelay': '42s'}]}}
                                      ).encode()))
        with patch('image_analysis.gemini_cloud.urllib.request.urlopen', side_effect=err):
            with self.assertRaises(GeminiAPIError) as result:
                infer(b'dummy-jpeg-data', 'fake-key')
        self.assertEqual(result.exception.status_code, 429)
        self.assertEqual(result.exception.retry_after_seconds, 42.0)
        self.assertNotIn('Sensitive-response-untrusted', str(result.exception))

    def test_changed_image_does_not_upload(self):
        with (self.source/'camera'/'0.png').open('ab') as f:
            f.write(b'altered')
        with patch('image_analysis.gemini_stage.infer', side_effect=AssertionError('No API allowed')):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                                      config=self.config)
        self.assertEqual(result['status'], 'paused_integrity_error')
        self.assertEqual(result['statuses']['integrity_mismatch'], 1)

    def test_view_only_is_offline(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=[self.prediction, KeyboardInterrupt]):
            first = run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                                     config=self.config)
        with patch('image_analysis.gemini_stage.infer', side_effect=AssertionError('No API allowed')):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                                      report_only=True)
        self.assertEqual(result['processed_records'], 1)
        self.assertTrue(Path(result['gallery']).is_file())

    def test_invalid_box_not_promoted_into_coordinates(self):
        pred = validate_prediction({'scene_type': 'screenshot', 'detections': [
            {'category': 'rifle', 'presence': 'depiction_only', 'box_2d': [40, 400, 20, 500]}]})
        self.assertIsNone(pred['detections'][0]['box_2d'])
        self.assertEqual(pred['detections'][0]['localization_status'], 'invalid_model_box')

    def test_cli_cloud_handoff_updates_status_without_offline_models(self):
        from acquisition import cli
        (self.run / "postprocessing_status.json").write_text(json.dumps({
            "status": "completed", "timeline": "completed"
        }), encoding="utf-8")
        with patch('image_analysis.gemini_stage.run_gemini_stage', return_value={
            'status': 'interrupted',
            'output_names': {'cloud': 'image-auto-gemini'},
            'gallery': str(self.run/'image-auto-gemini'/'gallery'/'index.html'),
        }) as stage:
            result = cli._run_automatic_image_phase(self.run/'manifest.json',
                        evidence_root=self.source)
        self.assertEqual(result['status'], 'interrupted')
        self.assertEqual(stage.call_count, 1)
        self.assertEqual(stage.call_args.kwargs['evidence_root'], self.source)
        state = json.loads((self.run/'postprocessing_status.json').read_text())
        self.assertEqual(state['image_analysis'], 'interrupted')
        self.assertEqual(state['timeline'], 'completed')
        self.assertTrue(state['image_cloud_output'].endswith('image-auto-gemini'))

    def test_refuses_upload_without_explicit_settings(self):
        with self.assertRaises(GeminiValidationError):
            run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                              config=dict(self.config, authorized=False))
        self.assertFalse((self.run/'image-auto-gemini'/'results.db').exists())
    def test_priority_user_media_before_app_private_download_assets(self):
        cases = [
            'data/com.google.android.apps.tips/files/download/data/default/drawable/ic_adaptive_audio.webp',
            'data/com.example.app/cache/image01.jpg',
            'media/0/DCIM/Camera/IMG_001.jpg',
            'media/0/Download/photo.jpg',
            'data/com.messaging.app/files/media/photo.jpg',
            'media/0/Pictures/.thumbnails/10000001.jpg',
        ]
        ordered = sorted(cases, key=lambda name: _priority({'source_path': name, 'size_bytes': 10000}))
        self.assertEqual(ordered[0], 'media/0/DCIM/Camera/IMG_001.jpg')
        self.assertEqual(ordered[1], 'media/0/Download/photo.jpg')
        self.assertEqual(ordered[-1], cases[0])
        self.assertGreater(_priority({'source_path': cases[-1]})[0], 0)
        self.assertEqual(_priority({'source_path': cases[0]})[0], 4)

    def test_identical_file_hash_reuses_inference_without_api_call(self):
        from shutil import copyfile
        copyfile(self.source/'camera'/'0.png', self.source/'camera'/'1.png')
        manifest = json.loads((self.run/'manifest.json').read_text(encoding='utf-8'))
        manifest['records'][1]['sha256'] = manifest['records'][0]['sha256']
        manifest['records'][1]['size_bytes'] = manifest['records'][0]['size_bytes']
        (self.run/'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
        with patch('image_analysis.gemini_stage.infer', return_value=self.prediction) as api:
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        self.assertEqual(api.call_count, 2)
        self.assertEqual(result['statuses']['reused'], 1)
        self.assertEqual(result['processed_records'], 3)

    def test_503_is_retried_with_bounded_backoff_then_pauses(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=GeminiAPIError('Gemini HTTP 503', status_code=503)) as api, \
             patch('image_analysis.gemini_stage.time.sleep') as sleeper:
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source,
                                      config={**self.config, 'max_retries': 2,
                                              'retry_base_seconds': 5})
        self.assertEqual(api.call_count, 3)
        self.assertEqual([call.args[0] for call in sleeper.call_args_list], [5.0, 10.0])
        self.assertEqual(result['status'], 'paused_api_error')
        self.assertEqual(result['processed_records'], 0)
        self.assertEqual(result['api_requests_this_session'], 3)

    def test_resume_has_results_gallery_without_manual_labeling_artifacts(self):
        with patch('image_analysis.gemini_stage.infer', side_effect=[self.prediction, KeyboardInterrupt]):
            run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        with patch('image_analysis.gemini_stage.infer', return_value=self.prediction):
            result = run_gemini_stage(run_dir=self.run, evidence_root=self.source, config=self.config)
        self.assertFalse((self.run/'image-auto-gemini'/'investigator_review.csv').exists())
        html_doc = Path(result['gallery']).read_text(encoding='utf-8')
        self.assertIn('Search source or category', html_doc)
        self.assertIn('SHA-256 cache reuse:', html_doc)
        self.assertIn('Gemini Image Results', html_doc)
        self.assertNotIn('investigator_review.csv', html_doc)

    def test_cli_resume_branch_is_not_unboundlocalerror(self):
        from acquisition import cli
        (self.run/'postprocessing_status.json').write_text(json.dumps({'timeline': 'completed'}), encoding='utf-8')
        with patch('image_analysis.gemini_stage.run_gemini_stage', return_value={
            'status': 'interrupted', 'output_names': {'cloud': 'image-auto-gemini'},
            'gallery': str(self.run/'image-auto-gemini'/'gallery'/'index.html'),
        }) as stage:
            cli.main(['resume-image', '--run-dir', str(self.run), '--evidence-root', str(self.source)])
        self.assertEqual(stage.call_count, 1)
        state = json.loads((self.run/'postprocessing_status.json').read_text(encoding='utf-8'))
        self.assertEqual(state['image_analysis'], 'interrupted')
        self.assertEqual(state['timeline'], 'completed')



if __name__ == '__main__':
    unittest.main()
