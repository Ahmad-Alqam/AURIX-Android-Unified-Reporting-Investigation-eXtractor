"""Offline security and integration checks for v3 app-media acquisition/recovery."""
import base64
import gzip
import hashlib
import io
import json
import shutil
import sqlite3
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from PIL import Image
from acquisition.phone_collector import allowed_app_data_path, allowed_phone_path
from image_analysis.deep_media import run_deep_media
from image_analysis.media_carving import carve_images, group_similar
from image_analysis.media_recovery import sqlite_freelist_pages, recovery_class
from image_analysis.social_artifacts import package_for


def img_bytes(fmt='PNG', size=(80,80), color=(100,110,120)):
    im = Image.new('RGB', size, color)
    buf = io.BytesIO(); im.save(buf, format=fmt)
    return buf.getvalue()


class MediaV3Integration(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.addCleanup(self.t.cleanup)
        self.base = Path(self.t.name)
        self.case = self.base/'CASE-A'/'run-1'
        self.case.mkdir(parents=True)
        self.root = self.base/'dataset'
        self.root.mkdir()
        self.records = []

    def add(self, name, content):
        path = self.root/name
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(content)
        self.records.append({'source_path':name, 'status':'hashed_baseline',
                             'sha256':hashlib.sha256(content).hexdigest(),
                             'size_bytes':len(content)})
        return path

    def run_stage(self):
        (self.case/'manifest.json').write_text(json.dumps({
            'source_type':'imported_directory', 'case_id':'CASE-A',
            'run_id':'run-1','records':self.records}))
        return run_deep_media(run_dir=self.case, evidence_root=self.root)

    def test_app_cache_embedded_png_and_alternate_sources(self):
        image = img_bytes()
        self.add('data/user/0/com.discord/cache/abcdef0123456789', b'HEAD'+image+b'TAIL')
        self.add('data/user/0/com.snapchat.android/cache/abcdef0123456789', image)
        result = self.run_stage()
        self.assertEqual(len(result['results']),1)
        self.assertEqual(len(result['results'][0]['alternate_sources']),1)
        first = result['results'][0]
        self.assertEqual(first['provenance']['byte_offset'],4)
        self.assertEqual(first['provenance']['extraction_method'],'embedded_image_carve')
        self.assertEqual(first['provenance']['app'],'discord')

    def test_media_trash_extensionless_and_thumbnails(self):
        a = img_bytes('PNG', color=(20,60,120))
        b = img_bytes('PNG', color=(20,160,100))
        self.add('sdcard/DCIM/Camera/.trashed-238711', a)
        self.add('sdcard/DCIM/.thumbnails/abcdef0123456789', b)
        result = self.run_stage()
        classes = {i['provenance']['source_class'] for i in result['results']}
        self.assertEqual(classes,{'trash_retained','thumbnail_cache'})
        self.assertEqual(result['stats']['trash_media_sources'],1)
        self.assertEqual(result['stats']['thumbnail_sources'],1)

    def test_zip_and_base64_cache_image(self):
        a=img_bytes('PNG',color=(50,70,90))
        b=img_bytes('PNG',color=(51,71,91))
        f=io.BytesIO()
        with zipfile.ZipFile(f,'w',compression=zipfile.ZIP_DEFLATED) as z:
            z.writestr('../arbitrary/../source-image.png',a)
        self.add('data/user/0/com.instagram.android/cache/photos.zip',f.getvalue())
        jsondoc=b'{"img":"data:image/png;base64,'+base64.b64encode(b)+b'"}'
        self.add('data/user/0/com.facebook.orca/files/media.json',jsondoc)
        result=self.run_stage()
        self.assertEqual(len(result['results']),2)
        methods={r['provenance']['extraction_method'] for r in result['results']}
        self.assertEqual(methods,{'archive_image','inline_base64_image'})
        self.assertFalse((self.case/'arbitrary').exists())

    def test_gzip_image_cache(self):
        image = img_bytes('PNG',color=(11,22,33))
        self.add('data/user/0/org.telegram.messenger/cache/image_cache/part.gz',gzip.compress(image))
        result=self.run_stage()
        self.assertEqual(len(result['results']),1)
        self.assertEqual(result['results'][0]['provenance']['extraction_method'],'compressed_cache_image')

    def test_social_artifact_candidates_from_plaintext_sqlite(self):
        name='data/user/0/com.whatsapp/databases/chat_plain.db'
        db=self.root/name
        db.parent.mkdir(parents=True,exist_ok=True)
        con=sqlite3.connect(db)
        con.execute('CREATE TABLE messages (message_id INTEGER, text TEXT, media BLOB, auth_token TEXT)')
        con.execute('INSERT INTO messages VALUES (?,?,?,?)',(5,'message for test',img_bytes(), 'DO_NOT_EXPORT_TOKEN'))
        con.commit(); con.close()
        data=db.read_bytes()
        self.records.append({'source_path':name,'status':'hashed_baseline',
                             'sha256':hashlib.sha256(data).hexdigest(), 'size_bytes':len(data)})
        report=self.run_stage()
        self.assertEqual(len(report['results']),1)
        text=(self.case/'deep-app-media'/'social_artifact_candidates.jsonl').read_text()
        rows=[json.loads(line) for line in text.splitlines()]
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['app'],'whatsapp')
        self.assertEqual(rows[0]['artifact_kind'],'message_candidate')
        self.assertEqual(rows[0]['interpretation'],'unverified_schema_candidate')
        self.assertNotIn('DO_NOT_EXPORT_TOKEN',text)
        self.assertEqual(rows[0]['fields']['text'],'message for test')

    def test_visual_groups_include_original_camera_image(self):
        im=Image.new('RGB',(80,80))
        for y in range(80):
            for x in range(80): im.putpixel((x,y),((x*5)%255,(y*3)%255,((x+y)*2)%255))
        jpg=io.BytesIO(); im.save(jpg,format='JPEG',quality=95)
        png=io.BytesIO(); im.save(png,format='PNG')
        self.add('sdcard/DCIM/Camera/photo.jpg',jpg.getvalue())
        self.add('sdcard/DCIM/.thumbnails/abcdef0123456789',png.getvalue())
        report=self.run_stage()
        groups=json.loads((self.case/'deep-app-media'/'visual_groups.json').read_text())
        self.assertGreaterEqual(len(groups['groups']),1)
        all_paths=[p for g in groups['groups'] for p in g['items']]
        self.assertIn('sdcard/DCIM/Camera/photo.jpg',all_paths)
        self.assertTrue(report['stats']['visual_duplicate_groups'] >= 1)

    def test_messenger_json_message_candidate_does_not_export_secret(self):
        doc=json.dumps({'messages':[{'message_id':3, 'text':'local sample',
                         'auth_token':'DO_NOT_INCLUDE','media_url':'https://example.invalid/media.jpg'}]}).encode()
        self.add('data/user/0/com.facebook.orca/files/local_chat.json',doc)
        result=self.run_stage()
        text=(self.case/'deep-app-media'/'social_artifact_candidates.jsonl').read_text()
        self.assertEqual(result['stats']['social_candidate_rows'],1)
        self.assertIn('local sample',text)
        self.assertNotIn('DO_NOT_INCLUDE',text)
        self.assertIn('unverified_json_candidate',text)

    def test_original_tampering_skips_derived_recovery(self):
        data=img_bytes()
        p=self.add('data/user/0/com.discord/cache/abc123456789abcd',data)
        p.write_bytes(b'tampered')
        result=self.run_stage()
        self.assertEqual(result['stats']['invalid_or_changed_carriers'],1)
        self.assertEqual(result['results'],[])

    @unittest.skipUnless(shutil.which('ffmpeg'), 'ffmpeg is optional')
    def test_local_video_keyframe_for_app_media(self):
        video=self.root/'sdcard/Movies/.trashed-1234.mp4'
        video.parent.mkdir(parents=True,exist_ok=True)
        r=subprocess.run([shutil.which('ffmpeg'), '-nostdin','-loglevel','error','-f','lavfi',
                         '-i','color=c=red:s=80x80:r=1', '-t','1','-c:v','mpeg4', '-y',str(video)],
                         stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=20)
        if r.returncode: self.skipTest('ffmpeg video encoder not available')
        data=video.read_bytes()
        self.records.append({'source_path':'sdcard/Movies/.trashed-1234.mp4',
                            'status':'hashed_baseline','sha256':hashlib.sha256(data).hexdigest(),
                            'size_bytes':len(data)})
        result=self.run_stage()
        self.assertEqual(result['stats']['video_frames'],1)
        self.assertEqual(result['results'][0]['provenance']['extraction_method'],'video_first_keyframe')


class ForensicPolicyTests(unittest.TestCase):
    def test_authorized_targeted_app_cache_media(self):
        for app in ('com.discord','com.snapchat.android','com.whatsapp',
                    'org.telegram.messenger','com.instagram.android','com.facebook.orca'):
            with self.subTest(app=app):
                self.assertTrue(allowed_app_data_path(f'/data/user/0/{app}/cache/image_cache/abcdef0123456789'))
                self.assertTrue(allowed_app_data_path(f'/data/user/0/{app}/cache/image.png'))
                self.assertFalse(allowed_app_data_path(f'/data/user/0/{app}/cache/auth_token'))
                self.assertFalse(allowed_app_data_path(f'/data/user/0/{app}/code_cache/abcdef0123456789'))
                self.assertFalse(allowed_app_data_path(f'/data/user/0/{app}/cache/../../system/file.png'))
                self.assertIsNotNone(package_for(f'/data/user/0/{app}/cache/image.png'))

    def test_android_trash_path_scope(self):
        self.assertTrue(allowed_phone_path('/sdcard/DCIM/Camera/.trashed-12345'))
        self.assertTrue(allowed_phone_path('/sdcard/.Trash/deleted.mp4'))
        self.assertFalse(allowed_phone_path('/sdcard/.Trash/../../data/user/0/secrets'))

    def test_sqlite_freelist_page_recognized_and_carved(self):
        # Synthetic SQLite header + trunk leaf-list. No assertion of true deletion.
        page_size=4096
        image=img_bytes('PNG',size=(15,15))
        raw=bytearray(page_size*3)
        raw[:16]=b'SQLite format 3\x00'
        raw[16:18]=page_size.to_bytes(2,'big')
        raw[32:36]=(2).to_bytes(4,'big')
        raw[36:40]=(2).to_bytes(4,'big')
        raw[page_size+4:page_size+8]=(1).to_bytes(4,'big')
        raw[page_size+8:page_size+12]=(3).to_bytes(4,'big')
        raw[page_size*2+100:page_size*2+100+len(image)] = image
        pages=list(sqlite_freelist_pages(bytes(raw)))
        self.assertEqual([p[0] for p in pages],[2,3])
        carved=list(carve_images(pages[1][2]))
        self.assertEqual(len(carved),1)
        self.assertEqual(carved[0][1],100)

    def test_embedded_stream_validated_not_false_positive(self):
        png=img_bytes('PNG')
        self.assertEqual(list(carve_images(b'prefix'+png+b'suffix'))[0][1],6)
        self.assertEqual(list(carve_images(b'prefix'+png[:30])),[])
        self.assertEqual(recovery_class('sdcard/DCIM/Camera/.trashed-12'),'trash_retained')

if __name__=='__main__': unittest.main()
