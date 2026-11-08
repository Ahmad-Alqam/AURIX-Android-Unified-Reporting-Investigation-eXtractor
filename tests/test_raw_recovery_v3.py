"""Offline opt-in contiguous image carving, provenance and Gemini integration."""
import hashlib
import io
import shutil
import subprocess
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from PIL import Image

from image_analysis.raw_recovery import carve_raw_image, load_raw_recovery
from image_analysis.deep_media import run_deep_media, load_derived, DeepMediaError
from image_analysis.gemini_stage import run_gemini_stage
from image_analysis.gemini_cloud import MODEL


class OfflineRawTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.run=self.base/'CASE-RAW'/'run-1'; self.run.mkdir(parents=True)
        (self.run/'manifest.json').write_text(json.dumps({'case_id':'CASE-RAW','run_id':'run-1',
                         'source_type':'rooted_usb','records':[]}))
        b=io.BytesIO(); Image.new('RGB',(40,40),(50,20,80)).save(b,'PNG')
        self.pixels=b.getvalue()
        self.raw=self.base/'readable-unencrypted.img'
        self.raw.write_bytes(b'\x00'*1536+self.pixels+b'\x00'*321)

    def test_raw_carving_and_gemini_integration(self):
        result=carve_raw_image(run_dir=self.run,raw_image=self.raw,max_scan_bytes=2*1024*1024)
        self.assertEqual(len(result['results']),1)
        item=result['results'][0]
        self.assertEqual(item['provenance']['byte_offset'],1536)
        self.assertEqual(item['provenance']['raw_file_sha256'],hashlib.sha256(self.raw.read_bytes()).hexdigest())
        self.assertEqual(len(load_raw_recovery(self.run)),1)
        run_deep_media(run_dir=self.run)
        self.assertEqual(len(load_derived(self.run,{},None)),1)
        config={'model':MODEL,'key':'fake-key','enabled':True,'authorized':True,
                'free_confirmed':True,'timeout':20}
        prediction={'scene_type':'photo','detections':[],'notes':'test'}
        with patch('image_analysis.gemini_stage.infer',return_value=prediction) as api:
            outcome=run_gemini_stage(run_dir=self.run,config=config)
        self.assertEqual(api.call_count,1)
        self.assertEqual(outcome['processed_records'],1)

    @unittest.skipUnless(shutil.which('ffmpeg'),'ffmpeg optional')
    def test_contiguous_deleted_video_candidate_recovery(self):
        video=self.base/'sample.mp4'
        proc=subprocess.run([shutil.which('ffmpeg'),'-nostdin','-loglevel','error',
            '-f','lavfi','-i','color=c=blue:s=80x80:r=1','-t','1',
            '-c:v','mpeg4','-y',str(video)],stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,timeout=20)
        if proc.returncode:self.skipTest('MP4 encoder unavailable')
        video_bytes=video.read_bytes()
        self.raw.write_bytes(b'\x00'*2048+video_bytes+b'\x00'*512)
        result=carve_raw_image(run_dir=self.run,raw_image=self.raw,max_scan_bytes=4*1024*1024)
        self.assertEqual(len(result['recovered_video_candidates']),1)
        item=result['recovered_video_candidates'][0]
        self.assertEqual(item['byte_offset'],2048)
        self.assertEqual((self.run/item['source_path']).read_bytes(),video_bytes)
        if shutil.which('ffmpeg'):
            self.assertEqual(item['verification'],'ffmpeg_frame_decoded')
            self.assertTrue(any(i['provenance']['extraction_method']=='raw_contiguous_video_keyframe'
                                for i in result['results']))

    def test_modified_raw_source_must_not_be_loaded(self):
        carve_raw_image(run_dir=self.run,raw_image=self.raw,max_scan_bytes=2*1024*1024)
        self.raw.write_bytes(b'changed')
        with self.assertRaises(DeepMediaError):
            load_raw_recovery(self.run)

if __name__=='__main__':unittest.main()
