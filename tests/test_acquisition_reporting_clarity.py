"""Keep acquisition collection coverage distinct from evidence integrity errors."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from acquisition.source_consistency import verify_candidate_baselines
from acquisition.diagnose import inspect
from reporting.insights import attention_items


class AcquisitionClarityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.run = Path(self.temp.name)/'CASE-DEMO'/'run-0001'
        self.file = self.run/'collected'/'media'/'message.db'
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(b'forensic-bytes')
        self.good = {
            'source_path': '/sdcard/message.db',
            'local_path': 'collected/media/message.db',
            'status': 'collected', 'sha256': hashlib.sha256(b'forensic-bytes').hexdigest(),
            'size_bytes': len(b'forensic-bytes')
        }
        self.failed = {'source_path':'/data/app/missing.db','status':'failed',
                       'reason':'Source size changed during capture'}
        self.manifest = self.run/'manifest.json'

    def _save(self, records):
        self.manifest.write_text(json.dumps({
            'case_id':'CASE-DEMO', 'run_id':'run-0001', 'source_type':'rooted_usb',
            'scan_status':'incomplete', 'warnings':['Some candidate files were not copied'],
            'records':records}),encoding='utf-8')

    def test_partial_coverage_not_misreported_as_changed(self):
        self._save([self.good, self.failed])
        result = verify_candidate_baselines(self.manifest)
        self.assertEqual(result['matched'],1)
        self.assertEqual(result['changed_or_unavailable'],0)
        self.assertEqual(result['uncovered_candidate_records'],1)
        self.assertEqual(result['status'],'verified_partial_coverage')
        self.assertTrue(result['collected_hashes_verified'])
        self.assertFalse(result['full_candidate_coverage'])
        # Never reclassify a genuine incomplete scan as complete.
        self.assertEqual(json.loads(self.manifest.read_text())['scan_status'],'incomplete')

    def test_real_hash_mismatch_remains_blocking(self):
        self._save([self.good,self.failed])
        self.file.write_bytes(b'tampered')
        result=verify_candidate_baselines(self.manifest)
        self.assertEqual(result['changed_or_unavailable'],1)
        self.assertEqual(result['status'],'changed_or_unavailable')
        self.assertFalse(result['collected_hashes_verified'])

    def test_readonly_diagnostics_reveal_warning_and_counts(self):
        self._save([self.good,self.failed])
        verify_candidate_baselines(self.manifest)
        before=self.manifest.read_bytes()
        detail=inspect(self.run)
        self.assertEqual(detail['integrity_interpretation'],'VERIFIED_COLLECTED_SUBSET_PARTIAL_COVERAGE')
        self.assertEqual(detail['record_status_counts']['failed'],1)
        self.assertEqual(detail['collected_sha256_changed_or_unavailable'],0)
        self.assertEqual(self.manifest.read_bytes(),before)

    def test_external_api_limit_is_informational(self):
        items=attention_items(acquisition={'scan_status':'complete','post_integrity_status':'completed',
            'integrity_details':{'changed_or_unavailable':0,'uncovered_candidate_records':0}},
            image={'status':'paused_api_error','coverage_pct':89.0,'remaining':79},
            timestamp_status=[],media_issues=[],saved_ai=[])
        self.assertEqual(len(items),1)
        self.assertEqual(items[0]['title'],'Image API limitation')
        self.assertEqual(items[0]['level'],'info')
        self.assertIn('79',items[0]['text'])

if __name__=='__main__':
    unittest.main()
