"""Deep media: deterministic extracted images, SHA-256 provenance, Gemini resume."""
import hashlib
import io
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PIL import Image
from image_analysis.deep_media import run_deep_media, resolve_derived, load_derived
from image_analysis.gemini_stage import run_gemini_stage
from image_analysis.gemini_cloud import MODEL


class DeepAppMediaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / 'extraction'
        self.root.mkdir()
        self.run = self.base / 'CASE-A' / 'run-1'
        self.run.mkdir(parents=True)
        im = Image.new('RGB', (40, 40), (160, 20, 20))
        buf = io.BytesIO()
        im.save(buf, format='PNG')
        self.image = buf.getvalue()
        self.cache = 'data/user/0/com.discord/cache/hashed_no_extension'
        self.database = 'data/user/0/com.sample/databases/media.db'
        self.rows = []
        for relative in [self.cache, self.database]:
            p = self.root / relative
            p.parent.mkdir(parents=True, exist_ok=True)
            if relative == self.cache:
                p.write_bytes(self.image)
            else:
                con = sqlite3.connect(p)
                con.execute('CREATE TABLE messages (thumb BLOB, note TEXT)')
                con.execute('INSERT INTO messages VALUES (?,?)', (self.image, 'ordinary text'))
                con.commit(); con.close()
            b = p.read_bytes()
            self.rows.append({'source_path':relative,'size_bytes':len(b),
                              'sha256':hashlib.sha256(b).hexdigest(), 'status':'hashed_baseline'})
        (self.run/'manifest.json').write_text(json.dumps({'case_id':'CASE-A','run_id':'run-1',
                  'source_type':'imported_directory','records':self.rows}))

    def test_signature_and_blob_provenance_without_original_changes(self):
        before = [(self.root / rec['source_path']).read_bytes() for rec in self.rows]
        out = run_deep_media(run_dir=self.run, evidence_root=self.root)
        self.assertEqual(len(out['results']), 1) # same image bytes deduplicated
        item = out['results'][0]
        self.assertEqual(item['sha256'], hashlib.sha256(self.image).hexdigest())
        p, sha, size = resolve_derived(self.run, item)
        self.assertEqual(p.read_bytes(), self.image)
        self.assertEqual(size, len(self.image))
        self.assertEqual(sha, item['sha256'])
        self.assertEqual([(self.root / r['source_path']).read_bytes() for r in self.rows], before)
        self.assertEqual(len(load_derived(self.run, {}, self.root)), 1)
        self.assertEqual(len(run_deep_media(run_dir=self.run, evidence_root=self.root)['results']), 1)

    def test_gemini_processes_derived_and_resumes_without_more_api_calls(self):
        config={'model':MODEL,'key':'fake-key','enabled':True,'authorized':True,
                'free_confirmed':True,'timeout':20}
        prediction={'scene_type':'photo','detections':[],'notes':'no targets'}
        with patch('image_analysis.gemini_stage.infer', return_value=prediction) as api:
            outcome=run_gemini_stage(run_dir=self.run,evidence_root=self.root,config=config)
        self.assertEqual(outcome['processed_records'], 1)
        self.assertEqual(api.call_count, 1)
        self.assertTrue(Path(outcome['gallery']).is_file())
        with patch('image_analysis.gemini_stage.infer', side_effect=AssertionError('repeated call')):
            resumed=run_gemini_stage(run_dir=self.run,evidence_root=self.root,config=config)
        self.assertEqual(resumed['status'], 'completed')

    def test_changed_source_cannot_be_used_to_extract_media(self):
        (self.root/self.cache).write_bytes(b'changed')
        result=run_deep_media(run_dir=self.run,evidence_root=self.root)
        self.assertEqual(len(result['results']), 1) # from valid sqlite, not tampered cache
        self.assertEqual(result['stats']['invalid_or_changed_carriers'],1)

    def test_unsafe_derived_path_rejected(self):
        self.assertRaises(Exception, resolve_derived, self.run,
                          {'source_path':'deep-app-media/images/../../manifest.json',
                           'sha256':'a'*64,'size_bytes':30})


if __name__ == '__main__':
    unittest.main()
