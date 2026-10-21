"""Install a pinned official ALEAPP release into the user cache."""

import hashlib
import http.client
import os
import platform
import shutil
import stat
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

from pathlib import Path, PurePosixPath


ALEAPP_VERSION = "2026.4.3"
MAX_ARCHIVE_BYTES = 100 * 1024 * 1024
MAX_EXPANDED_BYTES = 1024 * 1024 * 1024

WINDOWS_RELEASES = {
    "amd64": (
        "ALEAPP-2026.4.3-windows-x64-portable.zip",
        "e0c1585969c180886d9f4b177bef6513685c4153c1f545962bb771f0f8fa518f",
    ),
    "x86_64": (
        "ALEAPP-2026.4.3-windows-x64-portable.zip",
        "e0c1585969c180886d9f4b177bef6513685c4153c1f545962bb771f0f8fa518f",
    ),
    "arm64": (
        "ALEAPP-2026.4.3-windows-arm64-portable.zip",
        "5887b244daf2fc8b39a5fed6ee7ca930decde497288b299dcdff4686177ba093",
    ),
    "aarch64": (
        "ALEAPP-2026.4.3-windows-arm64-portable.zip",
        "5887b244daf2fc8b39a5fed6ee7ca930decde497288b299dcdff4686177ba093",
    ),
}


class AleappInstallError(Exception):
    """ALEAPP could not be securely installed or located."""


class AleappInstaller:
    """Download and verify the official Windows portable release."""

    def __init__(self, cache_root: Path | None = None):
        if cache_root is None:
            local_app_data = os.environ.get("LOCALAPPDATA")
            if local_app_data:
                base = Path(local_app_data)
            else:
                base = Path.home() / "AppData" / "Local"

            cache_root = base / "AURIX" / "tools" / "ALEAPP"

        self.cache_root = Path(cache_root).expanduser()
        self.asset_name, self.distribution_sha256 = (
            self._release_asset()
        )

    @staticmethod
    def _release_asset() -> tuple[str, str]:
        if sys.platform != "win32":
            raise AleappInstallError(
                "Managed ALEAPP setup currently supports Windows only; "
                "use --aleapp-path with a compatible ALEAPP executable"
            )

        machine = platform.machine().lower()
        asset = WINDOWS_RELEASES.get(machine)
        if asset is None:
            raise AleappInstallError(
                "Managed ALEAPP setup does not support Windows "
                "architecture: " + machine
            )

        return asset

    def _download(self, url: str, destination: Path) -> str:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "AURIX-ALEAPP-Installer"},
        )
        digest = hashlib.sha256()
        total = 0

        try:
            with urllib.request.urlopen(
                request,
                timeout=60
            ) as response, destination.open("xb") as output:
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break

                    total += len(block)
                    if total > MAX_ARCHIVE_BYTES:
                        raise AleappInstallError(
                            "ALEAPP release archive exceeds "
                            "the download size limit"
                        )

                    digest.update(block)
                    output.write(block)

        except AleappInstallError:
            raise

        except (
            OSError,
            urllib.error.URLError,
            http.client.HTTPException
        ) as error:
            raise AleappInstallError(
                "Could not download ALEAPP from the official "
                "GitHub release: " + str(error)
            ) from error

        return digest.hexdigest()

    @staticmethod
    def _extract_safely(
        archive_path: Path,
        destination: Path
    ) -> Path:
        destination.mkdir(parents=True, exist_ok=False)
        root = destination.resolve()
        expanded = 0

        try:
            with zipfile.ZipFile(archive_path) as archive:
                for member in archive.infolist():
                    relative = PurePosixPath(member.filename)

                    if (
                        relative.is_absolute()
                        or not relative.parts
                        or any(part in {"", ".", ".."} for part in relative.parts)
                        or "\\" in member.filename
                        or ":" in relative.parts[0]
                    ):
                        raise AleappInstallError(
                            "ALEAPP archive contains an unsafe path"
                        )

                    target = root.joinpath(*relative.parts)
                    try:
                        target.resolve().relative_to(root)
                    except ValueError:
                        raise AleappInstallError(
                            "ALEAPP archive path escapes its install folder"
                        ) from None

                    mode = member.external_attr >> 16
                    if stat.S_ISLNK(mode):
                        raise AleappInstallError(
                            "ALEAPP archive contains a symbolic link"
                        )

                    if member.is_dir():
                        target.mkdir(parents=True, exist_ok=True)
                        continue

                    expanded += member.file_size
                    if expanded > MAX_EXPANDED_BYTES:
                        raise AleappInstallError(
                            "ALEAPP archive exceeds the extraction "
                            "size limit"
                        )

                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(member) as source, target.open("xb") as output:
                        shutil.copyfileobj(source, output)

        except AleappInstallError:
            raise

        except (OSError, zipfile.BadZipFile, RuntimeError) as error:
            raise AleappInstallError(
                "Could not extract the verified ALEAPP archive: "
                + str(error)
            ) from error

        executables = list(destination.rglob("aleapp.exe"))
        if len(executables) != 1:
            raise AleappInstallError(
                "ALEAPP release must contain exactly one aleapp.exe"
            )

        return executables[0]

    def install(self) -> Path:
        """Return a cached ALEAPP executable, installing it if needed."""

        version_directory = self.cache_root / ("v" + ALEAPP_VERSION)
        if version_directory.exists():
            executables = list(version_directory.rglob("aleapp.exe"))
            if len(executables) == 1:
                return executables[0]
            raise AleappInstallError(
                "ALEAPP cache directory exists but is incomplete: "
                + str(version_directory)
                + "; remove that version folder and retry"
            )

        self.cache_root.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(
            prefix=".aleapp-install-",
            dir=self.cache_root
        ))

        try:
            archive_path = staging / self.asset_name
            url = (
                "https://github.com/abrignoni/ALEAPP/releases/download/"
                f"v{ALEAPP_VERSION}/{self.asset_name}"
            )
            actual_hash = self._download(url, archive_path)
            if actual_hash != self.distribution_sha256:
                raise AleappInstallError(
                    "ALEAPP release SHA-256 verification failed; "
                    "the archive was not installed"
                )

            runtime_directory = staging / "runtime"
            self._extract_safely(
                archive_path,
                runtime_directory
            )
            os.replace(runtime_directory, version_directory)

        except FileExistsError:
            executables = list(version_directory.rglob("aleapp.exe"))
            if len(executables) == 1:
                return executables[0]
            raise AleappInstallError(
                "A concurrent ALEAPP install left an invalid cache at: "
                + str(version_directory)
            ) from None

        finally:
            shutil.rmtree(staging, ignore_errors=True)

        executables = list(version_directory.rglob("aleapp.exe"))
        if len(executables) != 1:
            raise AleappInstallError(
                "Installed ALEAPP executable was not found in: "
                + str(version_directory)
            )

        return executables[0]
