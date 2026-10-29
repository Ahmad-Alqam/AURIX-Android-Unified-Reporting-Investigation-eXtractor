"""Offline checks for the managed ALEAPP version policy (no downloads)."""
import unittest
from pathlib import Path
from unittest.mock import patch

from acquisition import aleapp_installer


class ManagedAleappVersionTests(unittest.TestCase):
    def test_managed_version_is_pinned(self):
        self.assertEqual(aleapp_installer.ALEAPP_VERSION, "2026.4.3")

    def test_windows_archives_and_checksums_are_pinned(self):
        expected = {
            "amd64": "ALEAPP-2026.4.3-windows-x64-portable.zip",
            "x86_64": "ALEAPP-2026.4.3-windows-x64-portable.zip",
            "arm64": "ALEAPP-2026.4.3-windows-arm64-portable.zip",
            "aarch64": "ALEAPP-2026.4.3-windows-arm64-portable.zip",
        }
        self.assertEqual(set(aleapp_installer.WINDOWS_RELEASES), set(expected))
        for arch, (asset, sha) in aleapp_installer.WINDOWS_RELEASES.items():
            self.assertEqual(asset, expected[arch])
            self.assertEqual(len(sha), 64)
            self.assertTrue(all(c in "0123456789abcdef" for c in sha))

    def test_managed_installer_uses_versioned_cache(self):
        # Avoid platform-specific requirements by bypassing __init__.
        installer = object.__new__(aleapp_installer.AleappInstaller)
        installer.cache_root = Path("C:/TEST/AURIX/ALEAPP")
        installer.asset_name = "ALEAPP-2026.4.3-windows-x64-portable.zip"
        installer.distribution_sha256 = "0"*64
        with patch.object(Path, "exists", return_value=True), patch.object(
            installer, "_verified_cached_executable", return_value=Path("C:/test/aleapp.exe")
        ) as verify:
            installer.install()
        self.assertEqual(verify.call_args.args[0].name, "v2026.4.3")

    def test_release_url_contains_exact_tag(self):
        with patch.object(aleapp_installer.sys, "platform", "win32"), patch.object(
            aleapp_installer.platform, "machine", return_value="AMD64"
        ):
            name, sha = aleapp_installer.AleappInstaller._release_asset()
        self.assertEqual(name, "ALEAPP-2026.4.3-windows-x64-portable.zip")
        url = f"https://github.com/abrignoni/ALEAPP/releases/download/v{aleapp_installer.ALEAPP_VERSION}/{name}"
        self.assertIn("/v2026.4.3/", url)


if __name__ == "__main__":
    unittest.main()
