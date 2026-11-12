"""Regression tests for safe in-run outputs, temporal interpretation and exhibits."""
from __future__ import annotations

from contextlib import closing
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from investigation.pipeline import build, verify
from reporting import generate_reports
from reporting.generator import verify_report_package
from reporting.exhibits import build_verified_exhibits
from reporting.insights import temporal_audit
import test_investigation_phase


class ReportingV21Tests(unittest.TestCase):
    def setUp(self):
        test_investigation_phase.InvestigationPhaseTest.setUp(self)
        build(self.run)

    def test_reserved_run_reporting_directory_is_safe_and_non_destructive(self):
        before = verify(self.run)
        report = generate_reports(self.run, self.run/'reporting', fmt='html')
        self.assertEqual(Path(report['output_directory']).parent, self.run/'reporting')
        self.assertEqual(verify_report_package(report['output_directory'])['status'], 'verified')
        self.assertEqual(verify(self.run), before)

    def test_default_report_location_is_under_run(self):
        report = generate_reports(self.run, fmt='html')
        self.assertEqual(Path(report['output_directory']).parent, self.run/'reporting')
        html=(Path(report['output_directory'])/'AURIX_Investigation_Case_Brief.html').read_text(encoding='utf-8')
        self.assertIn('not a claim of continuous user activity', html) if 'Indexed UTC time fields range' in html else None

    def test_epoch_and_future_are_audited_not_silently_deleted(self):
        con=sqlite3.connect(':memory:')
        con.row_factory=sqlite3.Row
        con.execute('CREATE TABLE artifacts(timestamp_utc TEXT,timestamp_status TEXT,application TEXT,event_type TEXT,category TEXT,source_export TEXT,source_row INTEGER,record_id TEXT)')
        con.executemany('INSERT INTO artifacts VALUES (?,?,?,?,?,?,?,?)', [
            ('1970-01-01T00:00:00Z','parsed_utc','Android','file_modified','media','Media.tsv',1,'rec-epoch'),
            ('2026-11-10T10:00:00Z','parsed_utc','Snapchat','message_sent','communications','Chat.tsv',2,'rec-message'),
            ('2027-09-23T00:00:00Z','parsed_utc','Android','file_modified','media','Media.tsv',3,'rec-future'),
        ])
        audit=temporal_audit(con,as_of_utc='2026-11-12 10:00:00 UTC')
        self.assertEqual(audit['count'], 2)
        self.assertEqual({x['record_id'] for x in audit['examples']}, {'rec-epoch','rec-future'})
        self.assertEqual(con.execute('SELECT COUNT(*) FROM artifacts').fetchone()[0],3)
        con.close()

    def test_local_pdf_printer_accepts_only_embedded_png_jpeg_images(self):
        from reporting.pdf_renderer import _validate_self_contained, BrowserPDFError
        _validate_self_contained('<html><img src="data:image/jpeg;base64,AA=="></html>')
        _validate_self_contained('<html><img src="data:image/png;base64,AA=="></html>')
        with self.assertRaises(BrowserPDFError):
            _validate_self_contained('<html><img src="file:///tmp/private.jpg"></html>')

    def test_verified_phone_image_embeds_thumbnail_but_changed_image_cannot(self):
        from PIL import Image
        from hashlib import sha256
        source=self.run/'collected'/'media'/'0'/'Pictures'/'handgun.jpg'
        source.parent.mkdir(parents=True,exist_ok=True)
        Image.new('RGB',(90,70),'blue').save(source,'JPEG')
        data=source.read_bytes()
        relative='media/0/Pictures/handgun.jpg'
        expected=sha256(data).hexdigest()
        manifest={'source_type':'rooted_usb','records':[{'source_path':relative,'local_path':source.relative_to(self.run).as_posix(),
            'sha256':expected,'size_bytes':len(data),'status':'collected'}]}
        (self.run/'manifest.json').write_text(json.dumps(manifest),encoding='utf-8')
        gemini=self.run/'image-auto-gemini'
        gemini.mkdir(exist_ok=True)
        record={'source_path':relative,'source_sha256':expected,'status':'completed',
                'prediction':{'detections':[{'category':'handgun','presence':'depiction_only'}]}}
        (gemini/'findings.jsonl').write_text(json.dumps(record)+'\n',encoding='utf-8')
        good=build_verified_exhibits(self.run)
        self.assertEqual(good['candidates'],1)
        self.assertEqual(len(good['items']),1)
        self.assertEqual(good['items'][0]['source_sha256'],expected)
        self.assertTrue(good['items'][0]['data_uri'].startswith('data:image/jpeg;base64,'))
        source.write_bytes(b'not-the-original-image')
        bad=build_verified_exhibits(self.run)
        self.assertEqual(bad['items'],[])
        self.assertEqual(bad['unavailable'],1)


if __name__ == '__main__':
    unittest.main()
