"""Regression checks for ALEAPP's concurrently changing output directory.

Only disappearing entries during a *running* scan are tolerated. These tests
must not cause the monitor to ignore unsafe links, permission errors, or a
missing report root, and the final post-process scan remains strict.
"""

import contextlib
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from acquisition import aleapp_runner
from acquisition.aleapp_runner import AleappError, AleappRunner, _scan_output


class _MissingEntry:
    def __init__(self, path, mode=stat.S_IFREG):
        self.path = str(path)
        self.mode = mode

    def stat(self, *, follow_symlinks=True):
        raise FileNotFoundError(2, "Simulated file vanished during enumeration", self.path)


class _GhostDirectory:
    def __init__(self, path):
        self.path = str(path)

    def stat(self, *, follow_symlinks=True):
        return os.stat_result((stat.S_IFDIR | 0o755, 0, 0, 0, 0, 0, 0, 0, 0, 0))


class AleappOutputScannerRaceTests(unittest.TestCase):
    def test_stable_files_are_counted_accurately(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "nested").mkdir()
            (root / "a.bin").write_bytes(b"abc")
            (root / "nested" / "b.bin").write_bytes(b"12345")
            self.assertEqual(_scan_output(root), (8, 2))
            total, count = _scan_output(root, 3)
            self.assertGreater(total, 3)
            self.assertGreater(count, 0)
            self.assertEqual(_scan_output(root, 3, full_count=True), (8, 2))

    def test_none_windows_file_attributes_are_safe_for_root_and_entry(self):
        """Some Windows stat objects expose st_file_attributes=None, not 0."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            file_path = root / "regular.bin"
            file_path.write_bytes(b"abcd")
            original_lstat = Path.lstat
            original_scandir = os.scandir

            class _NullableAttributesEntry:
                def __init__(self, entry):
                    self.path = entry.path
                    self._entry = entry

                def stat(self, *, follow_symlinks=True):
                    result = self._entry.stat(follow_symlinks=follow_symlinks)
                    return SimpleNamespace(
                        st_mode=result.st_mode,
                        st_size=result.st_size,
                        st_file_attributes=None,
                    )

            def nullable_root_lstat(path, *args, **kwargs):
                result = original_lstat(path, *args, **kwargs)
                if Path(path) == root:
                    return SimpleNamespace(
                        st_mode=result.st_mode,
                        st_file_attributes=None,
                    )
                return result

            def nullable_entry_scan(folder):
                if Path(folder) == root:
                    wrapped = [
                        _NullableAttributesEntry(entry)
                        for entry in original_scandir(folder)
                    ]
                    return contextlib.nullcontext(wrapped)
                return original_scandir(folder)

            with mock.patch.object(Path, "lstat", nullable_root_lstat), mock.patch.object(
                aleapp_runner.os, "scandir", side_effect=nullable_entry_scan
            ):
                self.assertEqual(_scan_output(root), (4, 1))
                self.assertEqual(_scan_output(root, allow_transient_missing=True), (4, 1))

    def test_reparse_attribute_rejected_without_symlink_privileges(self):
        """A directory junction must be rejected even if symlink tests skip."""
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            original_scandir = os.scandir

            class _ReparseEntry:
                path = str(root / "junction")

                def stat(self, *, follow_symlinks=True):
                    return SimpleNamespace(
                        st_mode=stat.S_IFDIR | 0o755,
                        st_size=0,
                        st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                    )

            def simulated_scan(folder):
                if Path(folder) == root:
                    return contextlib.nullcontext([_ReparseEntry()])
                return original_scandir(folder)

            with mock.patch.object(aleapp_runner.os, "scandir", side_effect=simulated_scan):
                with self.assertRaisesRegex(AleappError, "link/reparse"):
                    _scan_output(root, allow_transient_missing=True)

    def test_disappearing_file_is_ignored_only_during_running_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "stable.bin").write_bytes(b"safe")
            original_scandir = os.scandir

            def simulated_scan(folder):
                if Path(folder) == root:
                    entries = list(original_scandir(folder))
                    entries.append(_MissingEntry(root / "gone.tmp"))
                    return contextlib.nullcontext(entries)
                return original_scandir(folder)

            with mock.patch.object(aleapp_runner.os, "scandir", side_effect=simulated_scan):
                self.assertEqual(_scan_output(root, allow_transient_missing=True), (4, 1))
                with self.assertRaises(FileNotFoundError):
                    _scan_output(root)  # Final-scan behavior is intentionally strict.

    def test_disappearing_nested_directory_does_not_kill_running_scan(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "stable.bin").write_bytes(b"safe")
            original_scandir = os.scandir

            def simulated_scan(folder):
                if Path(folder) == root:
                    entries = list(original_scandir(folder))
                    entries.append(_GhostDirectory(root / "removed-subdir"))
                    return contextlib.nullcontext(entries)
                return original_scandir(folder)

            with mock.patch.object(aleapp_runner.os, "scandir", side_effect=simulated_scan):
                self.assertEqual(_scan_output(root, allow_transient_missing=True), (4, 1))
                with self.assertRaises(FileNotFoundError):
                    _scan_output(root)

    def test_root_missing_is_always_fatal(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "missing-report"
            with self.assertRaises(FileNotFoundError):
                _scan_output(root, allow_transient_missing=True)

    def test_other_os_errors_are_not_swallowed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            original_scandir = os.scandir

            def simulated_scan(folder):
                if Path(folder) == root:
                    raise PermissionError(13, "Simulated access denied", str(root))
                return original_scandir(folder)

            with mock.patch.object(aleapp_runner.os, "scandir", side_effect=simulated_scan):
                with self.assertRaises(PermissionError):
                    _scan_output(root, allow_transient_missing=True)

    def test_symlink_is_still_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "report"
            root.mkdir()
            target = Path(temp) / "outside"
            target.write_bytes(b"private")
            try:
                (root / "link").symlink_to(target)
            except (NotImplementedError, OSError) as error:
                self.skipTest(f"Symlinks unavailable: {error}")
            with self.assertRaisesRegex(AleappError, "link/reparse"):
                _scan_output(root, allow_transient_missing=True)

    def test_monitor_failure_records_actionable_local_detail(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input"
            source.mkdir()
            script = root / "fake_aleapp.py"
            script.write_text("import time\ntime.sleep(1)\n", encoding="utf-8")
            with mock.patch.object(
                aleapp_runner,
                "_scan_output",
                side_effect=PermissionError(13, "Simulated output access denied", "output-file"),
            ):
                result = AleappRunner(script).run(source, root / "report", monitor_seconds=0.02)
            self.assertEqual(result.status, "monitor_failed")
            progress = json.loads((root / "aleapp_progress.json").read_text(encoding="utf-8"))
            self.assertIn("PermissionError", progress["monitor_error_detail"])
            self.assertIn("Simulated output access denied", progress["monitor_error_detail"])

    def test_final_output_scan_is_strict(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "input"
            source.mkdir()
            script = root / "fake_aleapp.py"
            script.write_text(
                "import pathlib, sys\n"
                "args = sys.argv\n"
                "out = pathlib.Path(args[args.index('-o') + 1])\n"
                "(out / 'result.txt').write_text('ok', encoding='utf-8')\n",
                encoding="utf-8",
            )
            real_scan = _scan_output
            flags = []

            def spy_scan(*args, **kwargs):
                flags.append(kwargs.get("allow_transient_missing", False))
                return real_scan(*args, **kwargs)

            with mock.patch.object(aleapp_runner, "_scan_output", side_effect=spy_scan):
                result = AleappRunner(script).run(source, root / "report", monitor_seconds=0.02)
            self.assertEqual(result.status, "completed")
            self.assertEqual(result.output_files, 2)  # result + ALEAPP log
            self.assertIn(True, flags)
            self.assertFalse(flags[-1])


if __name__ == "__main__":
    unittest.main()
