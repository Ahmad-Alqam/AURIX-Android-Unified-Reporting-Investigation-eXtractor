"""Regression coverage for partial rooted USB capture and ALEAPP gating."""
import hashlib
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from acquisition import cli
from acquisition.acquisition_manifest import write_manifest
from acquisition.aleapp_runner import AleappError


class UsbPartialAleappTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.run = self.root / "C1" / "run-000"
        self.run.mkdir(parents=True)
        self.content = b"a real captured artifact"
        self.file = self.run / "collected/sdcard/DCIM/Camera/test.jpg"
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(self.content)
        self.good = {
            "source_path": "/sdcard/DCIM/Camera/test.jpg",
            "local_path": "collected/sdcard/DCIM/Camera/test.jpg",
            "status": "collected",
            "sha256": hashlib.sha256(self.content).hexdigest(),
            "size_bytes": len(self.content),
            "categories": ["images"],
        }
        self.failed = {
            "source_path": "/data/user/0/com.discord/databases/volatile.db",
            "status": "failed", "reason": "PhoneError",
            "failure_detail": "Source changed size during acquisition",
            "categories": ["app_private_data"],
        }
        self.manifest = write_manifest(
            self.run, "rooted_usb", [self.good, self.failed],
            ["PARTIAL USB ACQUISITION: 1 discovered candidate failed"],
            scan_status="incomplete",
        )

    def test_partial_captured_subset_is_verified_and_labeled(self):
        result = cli._verified_usb_subset(
            self.manifest, json.loads(self.manifest.read_text()))
        self.assertEqual(result["verified_collected"], 1)
        self.assertEqual(result["not_collected"], 1)
        self.assertTrue(result["partial"])

    def test_modified_captured_file_blocks_analysis(self):
        self.file.write_bytes(b"tampered")
        with self.assertRaises(AleappError):
            cli._verified_usb_subset(self.manifest, json.loads(self.manifest.read_text()))

    def test_unsafe_collected_path_blocks_analysis(self):
        data = json.loads(self.manifest.read_text())
        data["records"][0]["local_path"] = "../outside"
        with self.assertRaises(AleappError):
            cli._verified_usb_subset(self.manifest, data)

    def _run_cli(self, strict=False):
        with patch.object(cli, "PhoneCollector") as phone, \
             patch.object(cli, "AleappRunner") as fake_aleapp, \
             patch.object(cli, "attach_analysis_result"), \
             patch.object(cli, "verify_candidate_baselines", return_value={
                 "matched": 1, "changed_or_unavailable": 0}), \
             patch.object(cli, "_run_postprocessing") as norm, \
             patch.object(cli, "_run_automatic_image_phase") as gemini, \
             patch("image_analysis.gemini_cloud.load_configuration", return_value={}), \
             patch("image_analysis.gemini_cloud.require_upload_authorization"), \
             redirect_stdout(StringIO()) as output:
            phone.return_value.collect.return_value = self.manifest
            fake_aleapp.return_value.run.return_value = SimpleNamespace(status="completed")
            args = ["usb", "--authorized", "--adb-path", "adb",
                    "--workspace", str(self.root), "--case-id", "C1",
                    "--aleapp-path", str(self.manifest)]
            if strict:
                args.append("--strict-usb-inventory")
            if strict:
                with self.assertRaises(SystemExit):
                    cli.main(args)
                norm.assert_not_called()
                gemini.assert_not_called()
                fake_aleapp.return_value.run.assert_not_called()
            else:
                cli.main(args)
                norm.assert_called_once()
                gemini.assert_called_once()
                fake_aleapp.return_value.run.assert_called_once()
                self.assertIn("PARTIAL USB acquisition", output.getvalue())

    def test_partial_phone_collection_runs_aleapp_on_verified_subset(self):
        self._run_cli(strict=False)
        data = json.loads(self.manifest.read_text())
        self.assertEqual(data["analysis_input_coverage"]["status"], "partial_usb_subset")
        self.assertEqual(data["analysis_input_coverage"]["not_collected"], 1)

    def test_strict_flag_refuses_partial_phone_collection(self):
        self._run_cli(strict=True)

    def test_existing_usb_run_can_continue_without_any_phone_connection(self):
        with patch.object(cli, "PhoneCollector") as phone, \
             patch.object(cli, "AleappRunner") as fake_aleapp, \
             patch.object(cli, "attach_analysis_result"), \
             patch.object(cli, "verify_candidate_baselines", return_value={
                 "matched": 1, "changed_or_unavailable": 0}), \
             patch.object(cli, "_run_postprocessing") as norm, \
             patch.object(cli, "_run_automatic_image_phase") as gemini, \
             patch("image_analysis.gemini_cloud.load_configuration", return_value={}), \
             patch("image_analysis.gemini_cloud.require_upload_authorization"), \
             redirect_stdout(StringIO()) as output:
            fake_aleapp.return_value.run.return_value = SimpleNamespace(status="completed")
            cli.main(["analyze-collected-usb", "--run-dir", str(self.run),
                      "--aleapp-path", str(self.manifest)])
            phone.assert_not_called()
            norm.assert_called_once()
            gemini.assert_called_once()
            self.assertIn("NO ADB transfer", output.getvalue())

    def test_existing_usb_run_with_report_refuses_overwrite(self):
        (self.run / "aleapp-report").mkdir()
        with patch.object(cli, "AleappRunner"), \
             patch("image_analysis.gemini_cloud.load_configuration", return_value={}), \
             patch("image_analysis.gemini_cloud.require_upload_authorization"), \
             redirect_stdout(StringIO()):
            with self.assertRaises(SystemExit):
                cli.main(["analyze-collected-usb", "--run-dir", str(self.run),
                          "--aleapp-path", str(self.manifest)])


if __name__ == "__main__":
    unittest.main()
