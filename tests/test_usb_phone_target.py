"""Regression tests: USB phone targeting, diagnostics and no emulator fallback."""
import io
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch, call

from acquisition.phone_collector import PhoneCollector, PhoneError


class TestUsbPhoneTarget(unittest.TestCase):
    def setUp(self):
        patcher = patch("acquisition.phone_collector.shutil.which", return_value="C:/trusted/adb.exe")
        patcher.start()
        self.addCleanup(patcher.stop)
        self.collector = PhoneCollector("C:/trusted/adb.exe")

    @staticmethod
    def done(data=b"device"):
        return subprocess.CompletedProcess(args=[], returncode=0, stdout=data, stderr=b"")

    def test_selects_physical_usb_not_emulator(self):
        with patch("acquisition.phone_collector.subprocess.run", return_value=self.done()) as run:
            self.collector._adb(["get-state"])
        command = run.call_args.args[0]
        self.assertEqual(command, ["C:/trusted/adb.exe", "-d", "get-state"])
        self.assertNotIn("-s", command)
        self.assertNotIn("emulator-5554", command)
        self.assertIs(run.call_args.kwargs["stderr"], subprocess.PIPE)
        self.assertTrue(run.call_args.kwargs["check"])

    def test_connected_root_adbd_uses_usb_only(self):
        with patch("acquisition.phone_collector.subprocess.run", side_effect=[self.done(), self.done(b"0")]) as run:
            self.collector.connect()
        self.assertEqual(run.call_count, 2)
        for c in run.call_args_list:
            self.assertEqual(c.args[0][1], "-d")
        self.assertFalse(self.collector.using_su)

    def test_su_fallback_is_usb_only(self):
        with patch("acquisition.phone_collector.subprocess.run", side_effect=[
            self.done(), self.done(b"2000"), self.done(b"0")
        ]) as run:
            self.collector.connect()
        self.assertTrue(self.collector.using_su)
        self.assertEqual(run.call_args.args[0], ["C:/trusted/adb.exe", "-d", "exec-out", "su", "-c", "id -u"])

    def test_root_adbd_status_is_printed_after_successful_check(self):
        output = io.StringIO()
        with patch("acquisition.phone_collector.subprocess.run", side_effect=[
            self.done(), self.done(b"0")
        ]), redirect_stdout(output):
            self.collector.connect()
        self.assertIn("[ADB] USB device: CONNECTED AND AUTHORIZED", output.getvalue())
        self.assertIn("[ROOT] Root access: CONFIRMED (UID 0)", output.getvalue())
        self.assertIn("[ROOT] Access method: root adbd", output.getvalue())
        self.assertNotIn("NOT AVAILABLE", output.getvalue())

    def test_su_root_status_is_printed_after_successful_check(self):
        output = io.StringIO()
        with patch("acquisition.phone_collector.subprocess.run", side_effect=[
            self.done(), self.done(b"2000"), self.done(b"0")
        ]), redirect_stdout(output):
            self.collector.connect()
        self.assertIn("[ROOT] Root access: CONFIRMED (UID 0)", output.getvalue())
        self.assertIn("[ROOT] Access method: su", output.getvalue())
        self.assertTrue(self.collector.using_su)

    def test_root_denied_never_prints_confirmed(self):
        error = subprocess.CalledProcessError(1, ["adb"], stderr=b"su: denied")
        output = io.StringIO()
        with patch("acquisition.phone_collector.subprocess.run", side_effect=[
            self.done(), self.done(b"2000"), error
        ]), redirect_stdout(output):
            with self.assertRaises(PhoneError):
                self.collector.connect()
        self.assertIn("[ROOT] Root access: NOT AVAILABLE", output.getvalue())
        self.assertNotIn("CONFIRMED", output.getvalue())

    def test_no_device_never_prints_root_confirmed(self):
        error = subprocess.CalledProcessError(1, ["adb"], stderr=b"device not found")
        output = io.StringIO()
        with patch("acquisition.phone_collector.subprocess.run", side_effect=error), redirect_stdout(output):
            with self.assertRaises(PhoneError):
                self.collector.connect()
        self.assertIn("[ADB] USB device: NOT READY", output.getvalue())
        self.assertNotIn("[ROOT] Root access: CONFIRMED", output.getvalue())

    def test_emulator_only_fails_closed_with_usb_guidance(self):
        err = subprocess.CalledProcessError(1, ["adb"], stderr=b"error: no devices/emulators found")
        with patch("acquisition.phone_collector.subprocess.run", side_effect=err):
            with self.assertRaisesRegex(PhoneError, "physical USB phone") as context:
                self.collector.connect()
        self.assertIn("intentionally ignores Android emulators", str(context.exception))
        self.assertIn("no devices/emulators found", str(context.exception))

    def test_unauthorized_usb_has_actionable_diagnostic(self):
        err = subprocess.CalledProcessError(1, ["adb"], stderr=b"error: device unauthorized")
        with patch("acquisition.phone_collector.subprocess.run", side_effect=err):
            with self.assertRaises(PhoneError) as context:
                self.collector.connect()
        self.assertIn("device unauthorized", str(context.exception))
        self.assertIn("USB debugging", str(context.exception))

    def test_non_device_state_rejected(self):
        with patch("acquisition.phone_collector.subprocess.run", return_value=self.done(b"offline")):
            with self.assertRaisesRegex(PhoneError, "not in 'device' state"):
                self.collector.connect()

    def test_root_denial_reported_without_emulator_fallback(self):
        err = subprocess.CalledProcessError(1, ["adb"], stderr=b"su: permission denied")
        with patch("acquisition.phone_collector.subprocess.run", side_effect=[self.done(), self.done(b"2000"), err]):
            with self.assertRaisesRegex(PhoneError, "root access") as context:
                self.collector.connect()
        self.assertIn("permission denied", str(context.exception))

    def test_timeout_reports_cable_and_authorization(self):
        with patch("acquisition.phone_collector.subprocess.run", side_effect=subprocess.TimeoutExpired(["adb"], 20)):
            with self.assertRaisesRegex(PhoneError, "timed out") as context:
                self.collector._adb(["get-state"])
        self.assertIn("USB debugging", str(context.exception))

    def test_transfer_remains_usb_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "copy.part"
            with patch("acquisition.phone_collector.subprocess.run", return_value=self.done()) as run:
                self.collector._copy_bounded("/data/system/packages.xml", target, expected_size=10)
            command = run.call_args.args[0]
            self.assertEqual(command[:2], ["C:/trusted/adb.exe", "-d"])
            self.assertEqual(command[2:4], ["exec-out", "sh"])
            self.assertNotIn("-s", command)
            self.assertEqual(run.call_args.kwargs["timeout"], 120)

    def test_transfer_adb_failure_includes_short_diagnostic(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "copy.part"
            err = subprocess.CalledProcessError(1, ["adb"], stderr=b"permission denied")
            with patch("acquisition.phone_collector.subprocess.run", side_effect=err):
                with self.assertRaisesRegex(PhoneError, "permission denied"):
                    self.collector._copy_bounded("/data/system/packages.xml", target, expected_size=10)

    def test_diagnostic_length_is_bounded(self):
        err = subprocess.CalledProcessError(1, ["adb"], stderr=b"a" * 10000)
        with patch("acquisition.phone_collector.subprocess.run", side_effect=err):
            with self.assertRaises(PhoneError) as context:
                self.collector._adb(["get-state"])
        self.assertLessEqual(len(str(context.exception)), 500)


if __name__ == "__main__":
    unittest.main()
