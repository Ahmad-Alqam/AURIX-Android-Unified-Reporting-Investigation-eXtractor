
"""Offline tests for AURIX acquisition and integrity modules."""

import hashlib
import json
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from acquisition.artifact_discovery import classify
from acquisition.dataset_importer import import_dataset
from acquisition.phone_collector import (
    PhoneCollector,
    allowed_phone_path
)

from integrity.integrity_verification import (
    IntegrityError,
    sha256_file
)


class AcquisitionTests(unittest.TestCase):

    def test_sha256_known_bytes(self):
        """Verify SHA-256 against a known value."""

        with tempfile.TemporaryDirectory() as tmp:

            file = Path(tmp) / "sample"
            file.write_bytes(b"abc")

            expected = hashlib.sha256(b"abc").hexdigest()

            self.assertEqual(
                sha256_file(file, 10),
                (expected, 3)
            )

    def test_file_size_limit(self):
        """Reject a file that exceeds the size limit."""

        with tempfile.TemporaryDirectory() as tmp:

            file = Path(tmp) / "large"
            file.write_bytes(b"12345")

            with self.assertRaises(IntegrityError):
                sha256_file(file, 4)

    def test_import_only_discovered_files(self):
        """Import only matching candidate files without copying."""

        with tempfile.TemporaryDirectory() as tmp:

            root = Path(tmp)
            source = root / "dataset"
            source.mkdir()

            (source / "photo.jpg").write_bytes(b"picture")
            (source / "unrelated.txt").write_bytes(
                b"not selected"
            )

            result = import_dataset(
                source,
                root / "workspace",
                "CASE1"
            )

            data = json.loads(result.read_text())

            self.assertEqual(len(data["records"]), 1)

            self.assertEqual(
                data["records"][0]["status"],
                "hashed_baseline"
            )

            self.assertFalse(
                (result.parent / "collected").exists()
            )

    def test_source_workspace_overlap_rejected(self):
        """Prevent outputs being stored inside original evidence."""

        with tempfile.TemporaryDirectory() as tmp:

            root = Path(tmp)
            source = root / "dataset"
            source.mkdir()

            with self.assertRaises(IntegrityError):
                import_dataset(
                    source,
                    source / "results",
                    "CASE2"
                )

    def test_path_allowlist(self):
        """Reject unauthorized or unsafe Android paths."""

        self.assertTrue(
            allowed_phone_path(
                "/sdcard/DCIM/Camera/sample.jpg"
            )
        )

        self.assertTrue(
            allowed_phone_path(
                "/sdcard/Pictures/100PINT/Pins/sample.jpg"
            )
        )

        self.assertTrue(
            allowed_phone_path(
                "/sdcard/Android/media/com.whatsapp/"
                "WhatsApp/Media/WhatsApp Images/sample.jpg"
            )
        )

        self.assertTrue(
            allowed_phone_path(
                "/data/user/0/com.samsung.android.providers.contacts/"
                "databases/contacts2.db"
            )
        )

        self.assertTrue(
            allowed_phone_path(
                "/data/user_de/0/com.android.chrome/"
                "app_chrome/Default/History-wal"
            )
        )

        self.assertTrue(
            allowed_phone_path(
                "/data/misc/wifi_share_profile/"
                "WifiConfigStore.xml"
            )
        )

        self.assertTrue(
            allowed_phone_path(
                "/data/user/0/com.samsung.android.providers.contacts/"
                "databases/calllog.db"
            )
        )

        self.assertTrue(
            allowed_phone_path(
                "/data/system/usagestats/0/usage-2026-10-21"
            )
        )

        self.assertFalse(
            allowed_phone_path(
                "/sdcard/DCIM/Camera/../../data/private.db"
            )
        )

        self.assertFalse(
            allowed_phone_path(
                "/data/local/tmp/secret.db"
            )
        )

        self.assertFalse(
            allowed_phone_path(
                "/data/user/0/com.example.app/databases/private.db"
            )
        )

        self.assertFalse(
            allowed_phone_path(
                "/sdcard/DCIM/Camera/$(id).jpg"
            )
        )

    def test_phone_discovery_uses_found_paths_only(self):
        """Use discovered artifact locations, not missing guesses."""

        collector = object.__new__(PhoneCollector)
        actual = (
            "/data/user/0/"
            "com.samsung.android.providers.contacts/"
            "databases/contacts2.db"
        )

        def fake_text(script, timeout=20):
            if script.startswith("find /data/user/0 "):
                return actual
            return ""

        with patch.object(
            collector,
            "_text",
            side_effect=fake_text
        ):
            paths, _ = collector.discover()

        self.assertIn(actual, paths)
        self.assertNotIn(
            "/data/user/0/com.android.providers.contacts/"
            "databases/contacts2.db",
            paths
        )

    def test_sqlite_sidecar_classification(self):
        """Associate SQLite WAL files with their parent artifact."""

        self.assertEqual(
            classify(
                "data/user/0/com.android.chrome/"
                "app_chrome/Default/History-wal"
            ),
            ["chromium"]
        )

    def test_symlink_rejected(self):
        """Ensure that local symbolic links are rejected."""

        with tempfile.TemporaryDirectory() as tmp:

            root = Path(tmp)
            real = root / "real.jpg"
            real.write_bytes(b"ok")

            link = root / "link.jpg"

            try:
                link.symlink_to(real)

            except (OSError, NotImplementedError):
                self.skipTest(
                    "Symlink creation is disabled on this machine"
                )

            with self.assertRaises(IntegrityError):
                sha256_file(link, 100)


if __name__ == "__main__":
    unittest.main()
