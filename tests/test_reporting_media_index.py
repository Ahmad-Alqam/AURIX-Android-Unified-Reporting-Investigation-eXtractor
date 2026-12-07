"""Regression tests for offline image inventory and safe report companion links."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from reporting.media_index import build_media_index, render_media_index, NAME
from reporting.pdf_renderer import _validate_self_contained, BrowserPDFError


class MediaIndexTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.run = Path(self.tmp.name) / 'CASE-T' / 'run-test'
        self.run.mkdir(parents=True)
        self.output = self.run / 'reporting' / 'report-fixed'
        self.output.mkdir(parents=True)

    def _put(self, relative: str, payload: bytes) -> tuple[str, int]:
        path = self.run / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(payload)
        return hashlib.sha256(payload).hexdigest(), len(payload)

    def _manifest(self, records, *, kind='rooted_usb'):
        (self.run / 'manifest.json').write_text(json.dumps({
            'case_id': 'CASE-T', 'run_id': 'run-test', 'source_type': kind,
            'records': records,
        }), encoding='utf-8')

    def test_verified_collected_images_link_but_failed_do_not(self):
        digest, size = self._put('collected/phone/photo.png', b'valid-png-payload')
        self._manifest([
            {'source_path': '/phone/photo.png', 'local_path': 'collected/phone/photo.png',
             'sha256': digest, 'size_bytes': size, 'status': 'collected'},
            {'source_path': '/phone/missing.jpg', 'sha256': digest,
             'size_bytes': size, 'status': 'failed'},
        ])
        result = build_media_index(self.run, self.output)
        self.assertEqual((result['original_candidates'], result['original_verified']), (2, 1))
        html = render_media_index(result, case_id='CASE-T', run_id='run-test')
        self.assertIn('href="../../collected/phone/photo.png"', html)
        self.assertIn('missing.jpg', html)
        self.assertNotIn('missing.jpg</a>', html)
        self.assertNotIn('data:image', html)

    def test_changed_or_symlinked_source_never_gets_link(self):
        digest, size = self._put('collected/picture.jpg', b'original')
        self._manifest([{'source_path': '/picture.jpg', 'status': 'collected',
                         'local_path': 'collected/picture.jpg', 'sha256': digest, 'size_bytes': size}])
        self.assertEqual(build_media_index(self.run, self.output)['original_verified'], 1)
        (self.run / 'collected/picture.jpg').write_bytes(b'modified')
        self.assertEqual(build_media_index(self.run, self.output)['original_verified'], 0)

    def test_derived_images_are_separately_qualified(self):
        derived = 'deep-app-media/images/test.jpg'
        digest, size = self._put(derived, b'derived-bytes')
        self._manifest([])
        manifest_sha = hashlib.sha256((self.run / 'manifest.json').read_bytes()).hexdigest()
        (self.run / 'deep-app-media/index.json').write_text(json.dumps({
            'manifest_sha256': manifest_sha,
            'results': [{'source_path': derived, 'sha256': digest, 'size_bytes': size,
                         'deep_media_derived': True}],
        }), encoding='utf-8')
        result = build_media_index(self.run, self.output)
        self.assertEqual((result['derived_candidates'], result['derived_verified']), (1, 1))
        self.assertEqual(result['original_verified'], 0)

    def test_imported_evidence_is_not_misrepresented_as_accessible(self):
        self._manifest([{'source_path': 'photos/camera.jpg', 'status': 'hashed_baseline',
                         'sha256': 'f' * 64, 'size_bytes': 12}], kind='imported_directory')
        result = build_media_index(self.run, self.output)
        self.assertEqual((result['original_candidates'], result['original_verified']), (1, 0))

    def test_gallery_escapes_untrusted_path(self):
        self._manifest([{'source_path': '/phone/<img src=x onerror=alert(1)>.jpg',
                         'status': 'failed'}])
        html = render_media_index(build_media_index(self.run, self.output),
                                  case_id='CASE-T', run_id='run-test')
        self.assertNotIn('<img src=x onerror', html)
        self.assertIn('&lt;img', html)

    def test_report_printer_allows_only_named_local_companion_files(self):
        local = (self.output / NAME).as_uri()
        _validate_self_contained(f'<html><a href="{local}">View acquired images</a></html>')
        _validate_self_contained('<html><a href="' + (self.output / 'AURIX_Technical_Forensic_Dossier.pdf').as_uri() + '">Technical</a></html>')
        for bad in ('https://host.test/img.png', 'file:///tmp/secrets.env',
                    'javascript:alert(1)', 'file://remotehost/AURIX_Collected_Images.html'):
            with self.subTest(bad=bad), self.assertRaises(BrowserPDFError):
                _validate_self_contained('<html><a href="' + bad + '">Bad</a></html>')


if __name__ == '__main__':
    unittest.main()
