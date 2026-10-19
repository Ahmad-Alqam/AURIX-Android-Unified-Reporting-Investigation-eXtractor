
"""Tests for AURIX directory scan status and acquisition manifests."""

import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from acquisition.artifact_discovery import (
    ScanReport,
    discover_directory
)

from acquisition.dataset_importer import import_dataset
from acquisition.acquisition_manifest import write_manifest


class ScanReportingTests(unittest.TestCase):

    def test_completed_scan(self):
        """A normal scan must be marked completed."""

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "data"
            root.mkdir()

            (root / "photo.jpg").write_bytes(b"test")
            (root / "other.txt").write_bytes(b"other")

            report = ScanReport()
            files = list(discover_directory(root, report=report))

            self.assertEqual(report.status, "completed")
            self.assertEqual(len(files), 1)
            self.assertEqual(report.entries_seen, 2)

    def test_scan_limit(self):
        """Reaching the entry limit must mark the scan incomplete."""

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "data"
            root.mkdir()

            (root / "a.jpg").write_bytes(b"a")
            (root / "b.jpg").write_bytes(b"b")

            report = ScanReport()

            list(discover_directory(
                root,
                max_entries=1,
                report=report
            ))

            self.assertEqual(report.status, "incomplete")
            self.assertTrue(report.limit_reached)

    def test_manifest_scope(self):
        """Verify the new manifest fields."""

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "data"
            source.mkdir()

            (source / "photo.jpg").write_bytes(b"test")

            manifest = import_dataset(
                source,
                root / "workspace",
                "CASE1",
                acquisition_scope="android_data_directory"
            )

            data = json.loads(manifest.read_text())

            self.assertEqual(
                data["acquisition_scope"],
                "android_data_directory"
            )

            self.assertEqual(
                data["scan_status"],
                "completed"
            )

            self.assertEqual(
                data["integrity_scope"],
                "discovered_candidate_files_only"
            )

            self.assertEqual(
                data["device_info_status"],
                "not_discovered"
            )

    def test_incomplete_manifest(self):
        """Incomplete scans must remain incomplete in the manifest."""

        import acquisition.dataset_importer as importer

        original = importer.discover_directory

        def limited(root, report):
            return original(
                root,
                max_entries=1,
                report=report
            )

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "data"
            source.mkdir()

            (source / "a.jpg").write_bytes(b"a")
            (source / "b.jpg").write_bytes(b"b")

            with patch.object(
                importer,
                "discover_directory",
                limited
            ):
                manifest = import_dataset(
                    source,
                    root / "workspace",
                    "CASE2"
                )

            data = json.loads(manifest.read_text())

            self.assertEqual(
                data["scan_status"],
                "incomplete"
            )

            self.assertTrue(
                data["scan_details"]["limit_reached"]
            )

    def test_unreadable_directory_error(self):
        """Simulate an os.walk permission error."""

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "data"
            root.mkdir()

            def fake_walk(root, topdown, followlinks, onerror):
                error = PermissionError(
                    13,
                    "Access denied",
                    str(root / "private")
                )

                onerror(error)
                yield str(root), [], []

            report = ScanReport()

            with patch(
                "acquisition.artifact_discovery.os.walk",
                side_effect=fake_walk
            ):
                list(discover_directory(root, report=report))

            self.assertEqual(report.status, "incomplete")

            self.assertEqual(
                report.errors[0]["relative_path"],
                "private"
            )

    def test_old_phone_manifest_call(self):
        """Existing phone collector calls must still work."""

        with tempfile.TemporaryDirectory() as temp:
            run = Path(temp) / "CASE1" / "run-test"
            run.mkdir(parents=True)

            manifest = write_manifest(
                run,
                "rooted_usb",
                [],
                []
            )

            data = json.loads(manifest.read_text())

            self.assertEqual(
                data["scan_status"],
                "not_recorded"
            )


if __name__ == "__main__":
    unittest.main()
