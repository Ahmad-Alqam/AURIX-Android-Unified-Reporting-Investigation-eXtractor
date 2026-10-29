"""python -m unittest discover -s tests -p test_normalization.py -v"""

import csv
from contextlib import closing
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from parsers.aleapp_tsv_reader import TsvInputError, iter_tsv_rows
from parsers.mapping_registry import mapping_for
from parsers.parser_manager import NormalizationError, normalize_aleapp, load_record_from_index
from parsers.timestamp_utils import parse_timestamp


class TestTimestamps(unittest.TestCase):
    def test_explicit_utc(self):
        t = parse_timestamp("2022-08-16 22:36:41.710000+00:00")
        self.assertEqual(t.utc, "2022-08-16T22:36:41.710000Z")
        self.assertEqual(t.status, "parsed_utc")

    def test_offset(self):
        self.assertEqual(parse_timestamp("2022-08-16T22:36:41+03:00").utc,
                         "2022-08-16T19:36:41Z")

    def test_naive_does_not_invent_timezone(self):
        t = parse_timestamp("2022-08-16 22:36:41")
        self.assertIsNone(t.utc)
        self.assertEqual(t.status, "unknown_timezone")

    def test_date_only_not_midnight(self):
        t = parse_timestamp("2022-08-16")
        self.assertIsNone(t.utc)
        self.assertEqual(t.status, "date_only")

    def test_numeric_unit_unknown(self):
        t = parse_timestamp("1655940123456")
        self.assertIsNone(t.utc)
        self.assertEqual(t.status, "numeric_unit_unknown")

    def test_invalid(self):
        self.assertEqual(parse_timestamp("2022-13-46 22:30:00Z").status, "invalid")

    def test_missing(self):
        self.assertEqual(parse_timestamp(" ").status, "missing")


class TestPipeline(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.source = self.root / "ALEAPP_Output_test"
        self.exports = self.source / "_TSV Exports"
        self.exports.mkdir(parents=True)
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps({
            "case_id": "CASE-T", "run_id": "run-123", "analysis": {"status": "completed", "tool_version": "test-1"}
        }), encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, filename, header, rows):
        with (self.exports / filename).open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.writer(f, delimiter="\t")
            w.writerow(header)
            w.writerows(rows)

    def _run(self, name="normalized", **kw):
        return normalize_aleapp(aleapp_output=self.source, manifest_path=self.manifest,
                                output=self.root / name, progress_every=0, **kw)

    def test_all_rows_preserved_and_sqlite_consistent(self):
        self._write("SMS Messages.tsv", ["Date", "Type", "Address", "Body", "MSG ID"], [
            ["2022-08-16 22:36:41.710000+00:00", "Received", "private_sender", "Private text\nwith newline", "42"],
            ["2022-08-16 22:36:41", "Sent", "private_receiver", "other", "43"]
        ])
        self._write("Unknown Export.tsv", ["Timestamp", "Secret"], [["", "value"]])
        result = self._run()
        self.assertEqual(result["rows_seen"], 3)
        self.assertEqual(result["records_normalized"], 3)
        outputs = self.root / "normalized"
        data = [json.loads(line) for line in (outputs / "forensic_records.jsonl").read_text(encoding="utf-8").splitlines()]
        self.assertEqual(data[0]["event_type"], "sms_received")
        self.assertEqual(data[0]["timestamp_utc"], "2022-08-16T22:36:41.710000Z")
        self.assertEqual(data[0]["raw_data"]["Body"], "Private text\nwith newline")
        self.assertEqual(data[0]["source_row"], 1)
        self.assertEqual(data[1]["timestamp_status"], "unknown_timezone")
        self.assertIsNone(data[1]["timestamp_utc"])
        self.assertFalse(data[0]["source_artifact_verified"])
        self.assertEqual(data[2]["mapping"], "generic")
        # sqlite3 context manager does not close a connection on exit.
        with closing(sqlite3.connect(outputs / "forensic_records.db")) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM forensic_records").fetchone()[0], 3)
            self.assertEqual(conn.execute("PRAGMA quick_check").fetchone()[0], "ok")
        self.assertEqual(load_record_from_index(outputs / "forensic_records.db", data[0]["record_id"])["raw_data"]["Body"], "Private text\nwith newline")
        self.assertEqual(data[0]["source_export_sha256"], hashlib.sha256((self.exports / "SMS Messages.tsv").read_bytes()).hexdigest())
        self.assertEqual(result["by_mapping"]["generic"], 1)

    def test_repeatable_ids_and_original_file_untouched(self):
        self._write("Web Visits.tsv", ["Visit Timestamp", "URL"], [["2022-09-15 12:15:08+00:00", "https://example.org"]])
        before = (self.exports / "Web Visits.tsv").read_bytes()
        self._run("n1", write_sqlite=False)
        self._run("n2", write_sqlite=False)
        record1 = json.loads((self.root / "n1/forensic_records.jsonl").read_text(encoding="utf-8"))
        record2 = json.loads((self.root / "n2/forensic_records.jsonl").read_text(encoding="utf-8"))
        self.assertEqual(record1["record_id"], record2["record_id"])
        self.assertEqual((self.exports / "Web Visits.tsv").read_bytes(), before)
        self.assertFalse((self.root / "n1/forensic_records.db").exists())

    def test_reject_existing_destination(self):
        self._write("OS Version.tsv", ["Property", "Property Value"], [["Build", "test"]])
        (self.root / "normalized").mkdir()
        with self.assertRaises(NormalizationError):
            self._run()

    def test_reject_output_inside_evidence_report(self):
        self._write("OS Version.tsv", ["Property", "Property Value"], [["Build", "test"]])
        with self.assertRaises(NormalizationError):
            normalize_aleapp(aleapp_output=self.source, manifest_path=self.manifest,
                             output=self.source / "normalized", progress_every=0)

    def test_reject_duplicate_headers(self):
        self._write("OS Version.tsv", ["Property", "Property"], [["A", "B"]])
        with self.assertRaises(NormalizationError):
            self._run()
        self.assertFalse((self.root / "normalized").exists())

    def test_bad_row_not_silently_discarded(self):
        self._write("OS Version.tsv", ["Property", "Property Value"], [["A", "B"], ["C", "D", "E"]])
        summary = self._run()
        self.assertEqual(summary["rows_seen"], 2)
        self.assertEqual(summary["records_normalized"], 1)
        self.assertEqual(summary["rows_rejected"], 1)
        errors = (self.root / "normalized/normalization_errors.jsonl").read_text(encoding="utf-8")
        self.assertIn("column_count_mismatch", errors)
        self.assertNotIn("C", errors)

    def test_photo_coordinates_not_proven_exif(self):
        self._write("Emulated Storage Metadata - Images.tsv", ["Date Taken", "Path", "Latitude", "Longitude", "Source DB Path"],
                    [["2022-11-24 12:57:35+00:00", "some.jpg", "11.2", "22.3", "/data/external.db"]])
        self._run()
        rec = json.loads((self.root / "normalized/forensic_records.jsonl").read_text(encoding="utf-8"))
        self.assertEqual(rec["category"], "photos")
        self.assertEqual(rec["source_artifact_hint"], "/data/external.db")
        self.assertFalse(rec["source_artifact_verified"])
        self.assertEqual(rec["record_type"], "observation")

    def test_missing_manifest(self):
        self._write("OS Version.tsv", ["Property", "Property Value"], [["Build", "test"]])
        self.manifest.unlink()
        with self.assertRaises(FileNotFoundError):
            self._run()

    def test_malformed_timezone_never_false_utc(self):
        self._write("SMS Messages.tsv", ["Date", "Type"], [["25/12/2022 20:30", "Received"]])
        self._run()
        rec = json.loads((self.root / "normalized/forensic_records.jsonl").read_text(encoding="utf-8"))
        self.assertIsNone(rec["timestamp_utc"])
        self.assertEqual(rec["timestamp_status"], "unrecognized_format")


if __name__ == "__main__":
    unittest.main()
