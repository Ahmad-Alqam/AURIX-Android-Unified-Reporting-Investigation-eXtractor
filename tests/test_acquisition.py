
"""Offline tests for AURIX acquisition and integrity modules."""

import hashlib
import io
import json
import tempfile
import unittest
import zipfile

from pathlib import Path
from unittest.mock import patch

import main as aurix_main

from acquisition.aleapp_runner import (
    AleappError,
    AleappRunner,
    attach_analysis_result
)
from acquisition.aleapp_installer import (
    AleappInstallError,
    AleappInstaller
)
from acquisition.artifact_discovery import classify
from acquisition.acquisition_manifest import write_manifest
from acquisition.cli import DEFAULT_WORKSPACE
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

    def test_main_launcher_starts_authorized_usb_workflow(self):
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp) / "workspace"
            with (
                patch("builtins.input", side_effect=["1", "yes", str(workspace)]),
                patch.object(aurix_main.cli, "main") as cli_main
            ):
                aurix_main.main()

            arguments = cli_main.call_args.args[0]
            self.assertEqual(
                Path(arguments[arguments.index("--workspace") + 1]),
                workspace
            )
        self.assertEqual(arguments[0], "usb")
        self.assertEqual(arguments[1], "--adb-path")
        self.assertEqual(Path(arguments[2]), aurix_main.ADB_PATH)
        self.assertIn("--authorized", arguments)
        self.assertIn("--with-aleapp", arguments)
        self.assertRegex(
            arguments[arguments.index("--case-id") + 1],
            r"^AURIX-\d{8}-\d{6}$"
        )

    def test_main_launcher_does_not_start_without_authorization(self):
        with (
            patch("builtins.input", side_effect=["1", "no"]),
            patch.object(aurix_main.cli, "main") as cli_main
        ):
            aurix_main.main()

        cli_main.assert_not_called()

    def test_default_workspace_is_outside_repository(self):
        """Keep default case output separate from checked-out source."""

        self.assertEqual(
            DEFAULT_WORKSPACE,
            Path("C:/AURIX-Cases")
        )

    def test_managed_aleapp_install_verifies_and_caches_release(self):
        """Install a release only after validating its pinned hash."""

        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr(
                "ALEAPP/aleapp.exe",
                b"synthetic executable"
            )

        archive_bytes = archive.getvalue()
        archive_hash = hashlib.sha256(archive_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as temp:
            def download(url, destination):
                _ = url
                destination.write_bytes(archive_bytes)
                return archive_hash

            with patch.object(
                AleappInstaller,
                "_release_asset",
                return_value=(
                    "ALEAPP-test-windows-x64-portable.zip",
                    archive_hash
                )
            ):
                installer = AleappInstaller(Path(temp) / "cache")

                with patch.object(
                    installer,
                    "_download",
                    side_effect=download
                ) as download_mock:
                    executable = installer.install()
                    cached = installer.install()

            self.assertEqual(executable, cached)
            self.assertTrue(executable.is_file())
            self.assertEqual(download_mock.call_count, 1)

    def test_managed_aleapp_rejects_checksum_mismatch(self):
        """Never extract an archive with an unexpected SHA-256."""

        with tempfile.TemporaryDirectory() as temp:
            archive_name = "ALEAPP-test-windows-x64-portable.zip"

            def download(url, destination):
                _ = url
                destination.write_bytes(b"untrusted archive")
                return "0" * 64

            with patch.object(
                AleappInstaller,
                "_release_asset",
                return_value=(archive_name, "1" * 64)
            ):
                installer = AleappInstaller(Path(temp) / "cache")

                with (
                    patch.object(
                        installer,
                        "_download",
                        side_effect=download
                    ),
                    self.assertRaisesRegex(
                        AleappInstallError,
                        "SHA-256"
                    )
                ):
                    installer.install()

            self.assertFalse(
                (Path(temp) / "cache" / "v2026.4.3").exists()
            )

    def test_managed_aleapp_rejects_zip_path_traversal(self):
        """Reject archive members that escape the installation folder."""

        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as output:
            output.writestr("../escaped.txt", b"unsafe")
            output.writestr("aleapp.exe", b"synthetic executable")

        archive_bytes = archive.getvalue()
        archive_hash = hashlib.sha256(archive_bytes).hexdigest()

        with tempfile.TemporaryDirectory() as temp:
            cache = Path(temp) / "cache"

            def download(url, destination):
                _ = url
                destination.write_bytes(archive_bytes)
                return archive_hash

            with patch.object(
                AleappInstaller,
                "_release_asset",
                return_value=(
                    "ALEAPP-test-windows-x64-portable.zip",
                    archive_hash
                )
            ):
                installer = AleappInstaller(cache)

                with (
                    patch.object(
                        installer,
                        "_download",
                        side_effect=download
                    ),
                    self.assertRaisesRegex(
                        AleappInstallError,
                        "unsafe path"
                    )
                ):
                    installer.install()

            self.assertFalse(Path(temp, "escaped.txt").exists())

    def test_aleapp_runner_and_manifest_integration(self):
        """Run ALEAPP CLI contract and record its report location."""

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "evidence"
            source.mkdir()
            (source / "device_info.json").write_text(
                "{}",
                encoding="utf-8"
            )
            run = root / "workspace" / "CASE3" / "run-test"
            run.mkdir(parents=True)
            manifest = write_manifest(
                run,
                "imported_directory",
                [],
                []
            )
            fake_aleapp = root / "aleapp.py"
            fake_aleapp.write_text(
                "import argparse\n"
                "from pathlib import Path\n"
                "parser = argparse.ArgumentParser()\n"
                "parser.add_argument('-t')\n"
                "parser.add_argument('-i', type=Path)\n"
                "parser.add_argument('-o', type=Path)\n"
                "args = parser.parse_args()\n"
                "assert args.t == 'fs'\n"
                "assert args.i.is_dir()\n"
                "(args.o / 'report.html').write_text('ok')\n",
                encoding="utf-8"
            )

            result = AleappRunner(
                fake_aleapp,
                tool_version="v2026.4.3",
                distribution_sha256="a" * 64
            ).run(
                source,
                run / "aleapp-report"
            )
            attach_analysis_result(manifest, result)

            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(result.status, "completed")
            self.assertEqual(
                result.tool_version,
                "v2026.4.3"
            )
            self.assertEqual(
                result.distribution_sha256,
                "a" * 64
            )
            self.assertEqual(
                data["analysis"]["tool"],
                "ALEAPP"
            )
            self.assertEqual(
                data["analysis"]["input_type"],
                "fs"
            )
            self.assertEqual(
                data["analysis"]["report_directory"],
                "aleapp-report"
            )
            self.assertEqual(
                data["analysis"]["tool_version"],
                "v2026.4.3"
            )
            self.assertEqual(
                data["analysis"]["distribution_sha256"],
                "a" * 64
            )
            self.assertTrue(
                (run / "aleapp-report" / "report.html").exists()
            )

    def test_aleapp_output_must_not_overlap_input(self):
        """Prevent ALEAPP output from becoming additional evidence."""

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "evidence"
            source.mkdir()
            fake_aleapp = root / "aleapp.py"
            fake_aleapp.write_text("", encoding="utf-8")

            with self.assertRaises(AleappError):
                try:
                    AleappRunner(fake_aleapp).run(
                        source,
                        source / "aleapp-report"
                    )
                except AleappError as error:
                    self.assertIn(
                        "must not overlap",
                        str(error)
                    )
                    raise

    def test_missing_aleapp_path_is_in_error_message(self):
        """Include the requested CLI path in setup errors."""

        with tempfile.TemporaryDirectory() as temp:
            missing = Path(temp) / "aleapp.exe"

            with self.assertRaises(AleappError) as context:
                AleappRunner(missing)

            self.assertIn(str(missing), str(context.exception))

    def test_aleapp_nonzero_exit_is_reported(self):
        """Preserve ALEAPP failure status for the manifest and caller."""

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "evidence"
            source.mkdir()
            fake_aleapp = root / "aleapp.py"
            fake_aleapp.write_text(
                "raise SystemExit(7)\n",
                encoding="utf-8"
            )

            result = AleappRunner(fake_aleapp).run(
                source,
                root / "report"
            )

            self.assertEqual(result.status, "failed")
            self.assertEqual(result.exit_code, 7)
            self.assertTrue(Path(result.log_file).exists())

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

    def test_import_hashes_inventory_for_aleapp_analysis(self):
        """Full ALEAPP input still requires an AURIX candidate SHA-256 baseline."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "dataset"
            source.mkdir()
            content = b"database"
            (source / "contacts2.db").write_bytes(content)

            manifest = import_dataset(source, root / "workspace", "CASE-ALEAPP")
            data = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(data["scan_status"], "completed")
            self.assertEqual(data["integrity_scope"], "discovered_candidate_files_only")
            self.assertEqual(len(data["records"]), 1)
            self.assertEqual(data["records"][0]["status"], "hashed_baseline")
            self.assertEqual(data["records"][0]["sha256"], hashlib.sha256(content).hexdigest())
            self.assertFalse((manifest.parent / "collected").exists())

    def test_cli_aleapp_import_keeps_inventory_and_runs_postprocessing(self):
        """Isolate CLI wiring; downstream normalization has separate tests."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "dataset"
            source.mkdir()
            content = b"database"
            (source / "contacts2.db").write_bytes(content)

            fake_aleapp = root / "aleapp.py"
            fake_aleapp.write_text(
                "import argparse\n"
                "from pathlib import Path\n"
                "parser = argparse.ArgumentParser()\n"
                "parser.add_argument('-t')\n"
                "parser.add_argument('-i', type=Path)\n"
                "parser.add_argument('-o', type=Path)\n"
                "args = parser.parse_args()\n"
                "assert args.t == 'fs'\n"
                "assert args.i.is_dir()\n"
                "(args.o / 'report.html').write_text('ok')\n",
                encoding="utf-8"
            )

            # The fake ALEAPP only exercises the CLI contract. It does not
            # produce _TSV Exports, so test normalization separately.
            with patch.object(aurix_main.cli, "_run_postprocessing") as postprocess, \
                 patch.object(aurix_main.cli, "_run_automatic_image_phase") as gemini, \
                 patch("image_analysis.gemini_cloud.load_configuration", return_value={}), \
                 patch("image_analysis.gemini_cloud.require_upload_authorization"):
                aurix_main.cli.main([
                    "import",
                    "--source", str(source),
                    "--workspace", str(root / "workspace"),
                    "--case-id", "CASE-ALEAPP-CLI",
                    "--aleapp-path", str(fake_aleapp)
                ])
            postprocess.assert_called_once()
            gemini.assert_called_once()

            [run_directory] = list(
                (root / "workspace" / "CASE-ALEAPP-CLI").iterdir()
            )
            data = json.loads((run_directory / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(data["scan_status"], "completed")
            self.assertEqual(data["integrity_scope"], "discovered_candidate_files_only")
            self.assertEqual(len(data["records"]), 1)
            self.assertEqual(data["records"][0]["status"], "hashed_baseline")
            self.assertEqual(data["analysis"]["status"], "completed")
            self.assertTrue((run_directory / "aleapp-report" / "report.html").is_file())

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
            _ = timeout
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
