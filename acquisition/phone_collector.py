
"""
Selective collection from one authorized rooted USB device.

Important:
This is not a complete or atomic forensic acquisition.
"""

import os
import posixpath
import re
import shlex
import shutil
import subprocess

from pathlib import Path

from integrity.integrity_verification import (
    IntegrityError,
    sha256_file
)

from .acquisition_manifest import (
    new_run,
    write_manifest
)

from .artifact_discovery import (
    CATEGORIES,
    IMAGES,
    classify
)


# Initial candidate paths.
# These must be verified for the actual Android version.
KNOWN_FILES = (
    "/system/build.prop",
    "/data/system/packages.xml",

    "/data/user/0/com.android.providers.contacts/"
    "databases/contacts2.db",

    "/data/user/0/com.android.providers.telephony/"
    "databases/mmssms.db",

    "/data/user/0/com.google.android.apps.messaging/"
    "databases/bugle_db",

    "/data/user/0/com.android.chrome/"
    "app_chrome/Default/History",

    "/data/misc/apexdata/com.android.wifi/"
    "WifiConfigStore.xml",

    "/data/misc/wifi/WifiConfigStore.xml",

    "/data/user/0/com.whatsapp/databases/msgstore.db",

    "/data/user/0/org.telegram.messenger/"
    "files/cache4.db",

    "/data/user/0/com.facebook.orca/"
    "databases/threads_db2",
)


# Only these shared-storage locations are searched for images.
MEDIA_DIRS = (
    "/sdcard/DCIM/Camera",
    "/sdcard/Pictures/Screenshots"
)

SIDECARS = ("-wal", "-shm", "-journal")

ALLOWED_CHARS = re.compile(
    r"/[a-zA-Z0-9_./ -]{1,450}\Z"
)

HASH = re.compile(r"[0-9a-fA-F]{64}\Z")


def allowed_phone_path(path: str) -> bool:
    """Restrict collection to approved source paths."""

    if not ALLOWED_CHARS.fullmatch(path):
        return False

    # Reject non-normalized paths and traversal-like patterns.
    if (
        posixpath.normpath(path) != path
        or "//" in path
        or "/./" in path
    ):
        return False

    # Approved known artifact files and SQLite sidecars.
    if path in KNOWN_FILES or any(
        path == p + suffix
        for p in KNOWN_FILES
        for suffix in SIDECARS
    ):
        return True

    # Media files are allowed only inside approved directories.
    return any(
        path.startswith(base + "/")
        and len(path[len(base) + 1:].split("/")) <= 2
        and Path(path).suffix.lower() in IMAGES
        for base in MEDIA_DIRS
    )


class PhoneError(Exception):
    """Connection, authorization or acquisition failure."""


class PhoneCollector:
    """Collect selected files from a rooted Android USB device."""

    def __init__(self, adb_path: str):

        # Require an explicitly selected ADB executable.
        binary = shutil.which(adb_path)

        if not binary:
            raise PhoneError(
                "Selected ADB executable not found"
            )

        self.adb_path = binary
        self.using_su = False

    def _adb(
        self,
        args: list[str],
        timeout: int = 20
    ) -> bytes:
        """
        Execute ADB through subprocess.

        Security:
        - USB-only selection using -d.
        - No local shell.
        - Command timeout.
        - Limit textual output size.
        """

        try:
            result = subprocess.run(
                [self.adb_path, "-d", *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                check=True,
                timeout=timeout
            )

        except (OSError, subprocess.SubprocessError):
            raise PhoneError(
                "ADB operation failed or timed out"
            ) from None

        if len(result.stdout) > 128_000:
            raise PhoneError(
                "Unexpectedly long device response"
            )

        return result.stdout.strip()

    def connect(self) -> None:
        """
        Verify that one authorized USB device is available.

        Check existing root access without attempting rooting.
        """

        if self._adb(["get-state"]) != b"device":
            raise PhoneError(
                "No authorized USB device"
            )

        # Some test devices already run adbd with root privileges.
        try:
            if self._adb(
                ["exec-out", "id", "-u"]
            ) == b"0":
                return

        except PhoneError:
            pass

        # Otherwise ask the existing root manager for permission.
        if self._adb(
            ["exec-out", "su", "-c", "id -u"],
            timeout=35
        ) != b"0":
            raise PhoneError(
                "Root permission unavailable or denied"
            )

        self.using_su = True

    def _shell_args(self, script: str) -> list[str]:
        """
        Prepare device-side command arguments.

        Scripts must be internally generated using fixed
        commands and correctly quoted, approved paths.
        """

        if self.using_su:
            return ["exec-out", "su", "-c", script]

        return ["exec-out", "sh", "-c", script]

    def _text(
        self,
        script: str,
        timeout: int = 20
    ) -> str:
        """Execute a predefined read-only device operation."""

        return self._adb(
            self._shell_args(script),
            timeout
        ).decode("utf-8", "replace")

    def discover(self) -> tuple[list[str], list[str]]:
        """
        Locate supported candidate files on the phone.

        Discovery is restricted to known files and image folders.
        """

        found = []
        warnings = []

        # Check known databases and related files.
        for base in KNOWN_FILES:

            for path in (
                base,
                *(base + suffix for suffix in SIDECARS)
            ):

                quoted = shlex.quote(path)

                try:
                    # Do not collect final-component symbolic links.
                    self._text(
                        f"test -f {quoted} && test ! -L {quoted}"
                    )

                    found.append(path)

                except PhoneError:
                    # The candidate may be absent or inaccessible.
                    pass

        # Search selected media directories, not the entire phone.
        for base in MEDIA_DIRS:

            try:
                listing = self._text(
                    f"find {shlex.quote(base)} "
                    "-maxdepth 2 -type f | head -n 201",
                    timeout=45
                ).splitlines()

                if len(listing) > 200:
                    warnings.append(
                        f"Media listing truncated: {base}"
                    )

                found.extend(
                    p for p in listing[:200]
                    if allowed_phone_path(p)
                )

            except PhoneError:
                warnings.append(
                    f"Media directory not accessible: {base}"
                )

        # Remove duplicate paths while maintaining order.
        return (
            list(dict.fromkeys(
                p for p in found
                if allowed_phone_path(p)
            )),
            warnings
        )

    def _copy_bounded(
        self,
        remote: str,
        destination: Path,
        expected_size: int
    ) -> None:
        """
        Stream a selected file from the phone.

        Device-side head limits the transferred data.
        ADB exec-out preserves binary output.
        """

        quoted = shlex.quote(remote)

        script = (
            f"head -c {expected_size + 1} {quoted}"
        )

        with destination.open("xb") as output:

            try:
                subprocess.run(
                    [
                        self.adb_path,
                        "-d",
                        *self._shell_args(script)
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=output,
                    stderr=subprocess.DEVNULL,
                    timeout=120,
                    check=True
                )

            except (OSError, subprocess.SubprocessError):
                raise PhoneError(
                    "Selected file transfer failed"
                ) from None

    def collect(
        self,
        workspace: Path,
        case_id: str,
        max_file_mb: int = 256,
        max_total_mb: int = 2048
    ) -> Path:
        """Collect and verify selected forensic candidate files."""

        if max_file_mb <= 0 or max_total_mb <= 0:
            raise ValueError(
                "Size limits must be positive"
            )

        # Confirm USB and root authorization.
        self.connect()

        run = new_run(workspace, case_id)

        paths, warnings = self.discover()

        warnings += [
            "LIVE DEVICE: files may change; this is not "
            "an atomic forensic snapshot.",

            "Only allowlisted paths were attempted. "
            "Missing records do not prove absence."
        ]

        records = []
        seen = set()

        budget = max_total_mb * 1024 * 1024
        file_limit = max_file_mb * 1024 * 1024

        for remote in paths:

            categories = classify(remote)
            seen.update(categories)

            record = {
                "source_path": remote,
                "categories": categories,
                "status": "failed"
            }

            # Store only selected files in the local workspace.
            destination = (
                run
                / "collected"
                / remote.lstrip("/")
            )

            destination.parent.mkdir(
                parents=True,
                exist_ok=True
            )

            # Temporary file is not considered completed evidence.
            partial = destination.with_name(
                destination.name + ".part"
            )

            try:
                quoted = shlex.quote(remote)

                # Check existence and final-component symlink status.
                self._text(
                    f"test -f {quoted} && test ! -L {quoted}"
                )

                # Check source size before transfer.
                size_text = self._text(
                    f"stat -c %s {quoted}"
                ).strip()

                if not size_text.isdecimal():
                    raise PhoneError(
                        "Cannot read source file size"
                    )

                expected = int(size_text)

                if (
                    expected > file_limit
                    or expected > budget
                ):
                    record["status"] = "skipped_size_limit"

                else:
                    # Copy selected file to temporary local storage.
                    self._copy_bounded(
                        remote,
                        partial,
                        expected
                    )

                    # Calculate SHA-256 of the collected file.
                    local_hash, size = sha256_file(
                        partial,
                        file_limit + 1
                    )

                    if size != expected:
                        raise PhoneError(
                            "Source changed size during acquisition"
                        )

                    # Calculate source-side SHA-256 after transfer.
                    # This cannot guarantee an atomic live snapshot.
                    try:
                        hash_result = self._text(
                            f"sha256sum {quoted}",
                            timeout=120
                        ).split()

                        remote_hash = (
                            hash_result[0]
                            if hash_result else ""
                        )

                    except PhoneError:
                        remote_hash = ""

                    if HASH.fullmatch(remote_hash):

                        if remote_hash.lower() != local_hash:
                            raise PhoneError(
                                "Source hash does not match captured bytes"
                            )

                        verification = (
                            "source_hash_matched_after_copy"
                        )

                    else:
                        # The acquired copy still has a hash baseline.
                        # But source-to-copy verification is unavailable.
                        verification = "baseline_only"

                    # Finalize only after successful local checks.
                    os.replace(partial, destination)

                    budget -= size

                    record.update(
                        status="collected",
                        sha256=local_hash,
                        size_bytes=size,
                        verification=verification,
                        local_path=destination.relative_to(
                            run
                        ).as_posix()
                    )

            except (
                OSError,
                IntegrityError,
                PhoneError
            ) as error:

                record["reason"] = type(error).__name__

            finally:
                # Delete incomplete temporary transfers.
                partial.unlink(missing_ok=True)

            records.append(record)

        # Report candidate categories that were not discovered.
        for category in CATEGORIES:

            if category not in seen:
                warnings.append(
                    "No candidate discovered for: " + category
                )

        return write_manifest(
            run,
            "rooted_usb",
            records,
            warnings
        )
