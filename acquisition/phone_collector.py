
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


# Files with stable system locations.
FIXED_FILES = (
    "/system/build.prop",
    "/data/system/packages.xml",
)


# Shared-storage roots searched for supported image files.
MEDIA_DIRS = (
    "/sdcard/DCIM",
    "/sdcard/Pictures",
    "/sdcard/Android/media",
    "/sdcard/Download",
    "/sdcard/Documents",
)

DISCOVERY_ROOTS = (
    "/data/user/0",
    "/data/user_de/0",
    "/data/misc",
    "/data/system",
    "/data/property",
)

DISCOVERABLE_FILES = (
    "persistent_properties",
    "contacts2.db",
    "calllog.db",
    "mmssms.db",
    "bugle_db",
    "History",
    "places.sqlite",
    "WifiConfigStore.xml",
    "wpa_supplicant.conf",
    "msgstore.db",
    "cache4.db",
    "threads_db2",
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
    if path in FIXED_FILES or any(
        path == p + suffix
        for p in FIXED_FILES
        for suffix in SIDECARS
    ):
        return True

    dynamic_names = {
        name + suffix
        for name in DISCOVERABLE_FILES
        for suffix in ("", *SIDECARS)
    }

    if (
        any(path.startswith(root + "/") for root in DISCOVERY_ROOTS)
        and (
            posixpath.basename(path) in dynamic_names
            or "/usagestats/" in path
        )
        and classify(path)
    ):
        return True

    # Media files are allowed only inside approved directories.
    return any(
        path.startswith(base + "/")
        and len(path[len(base) + 1:].split("/")) <= 5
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
        Run a command against a physically connected USB Android device.

        ADB -d intentionally excludes emulators. Do not replace it with -e,
        -s emulator-..., or an unqualified adb invocation: the latter could
        select an unintended device when more than one is connected.
        """

        try:
            result = subprocess.run(
                [self.adb_path, "-d", *args],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                check=True,
                timeout=timeout
            )
        except subprocess.TimeoutExpired:
            raise PhoneError(
                "USB ADB command timed out. Check the cable, USB debugging "
                "authorization, and whether the phone is responding."
            ) from None
        except subprocess.CalledProcessError as exc:
            # ADB's diagnostic is necessary to distinguish an absent phone,
            # an unauthorized phone, and a command rejected by Android.
            # Bound and sanitize it; do not echo remote file contents.
            stderr = exc.stderr or b""
            detail = (
                stderr.decode("utf-8", "replace")
                if isinstance(stderr, bytes) else str(stderr)
            )
            detail = " ".join(detail.split())[:400]
            raise PhoneError(
                "USB ADB command failed"
                + (": " + detail if detail else
                   " (no diagnostic from adb; check USB debugging/authorization)")
            ) from None
        except OSError as exc:
            raise PhoneError(
                "Unable to launch the configured ADB executable "
                f"({type(exc).__name__})."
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

        # Surface the same validation used for the acquisition security gate.
        # This does not make a separate (possibly inconsistent) root check.
        self.using_su = False
        print("[ADB] Checking physical USB device...", flush=True)
        try:
            state = self._adb(["get-state"])
        except PhoneError as exc:
            print("[ADB] USB device: NOT READY", flush=True)
            raise PhoneError(
                "No usable authorized physical USB phone. "
                "AURIX intentionally ignores Android emulators. "
                "Check the USB cable, USB debugging approval, and run "
                "'adb -d get-state' with the same ADB executable. "
                f"Details: {exc}"
            ) from exc

        if state != b"device":
            print("[ADB] USB device: NOT READY", flush=True)
            raise PhoneError(
                "The physical USB phone is not in 'device' state "
                f"(reported: {state.decode('utf-8', 'replace')[:80]!r}). "
                "Approve USB debugging on the phone."
            )

        print("[ADB] USB device: CONNECTED AND AUTHORIZED", flush=True)
        print("[ROOT] Checking root access...", flush=True)

        # Some test devices already run adbd with root privileges.
        try:
            if self._adb(
                ["exec-out", "id", "-u"]
            ) == b"0":
                print("[ROOT] Root access: CONFIRMED (UID 0)", flush=True)
                print("[ROOT] Access method: root adbd", flush=True)
                return

        except PhoneError:
            pass

        # Otherwise ask the existing root manager for permission.
        try:
            root_uid = self._adb(
                ["exec-out", "su", "-c", "id -u"],
                timeout=35
            )
        except PhoneError as exc:
            print("[ROOT] Root access: NOT AVAILABLE", flush=True)
            raise PhoneError(
                "The USB phone is connected, but root access via 'su' "
                f"failed or was denied. Details: {exc}"
            ) from exc

        if root_uid != b"0":
            print("[ROOT] Root access: NOT AVAILABLE", flush=True)
            raise PhoneError(
                "The USB phone is connected, but 'su' did not return "
                "root UID 0. Grant AURIX's ADB shell root permission."
            )

        self.using_su = True
        print("[ROOT] Root access: CONFIRMED (UID 0)", flush=True)
        print("[ROOT] Access method: su", flush=True)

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

    def _is_regular_file(self, path: str) -> bool:
        """Check a remote path without relying on ADB exit status."""

        quoted = shlex.quote(path)
        marker = "__AURIX_REGULAR_FILE__"
        result = self._text(
            f"if test -f {quoted} && test ! -L {quoted}; "
            f"then printf '%s' {shlex.quote(marker)}; fi"
        )
        return result.strip() == marker

    def discover(self) -> tuple[list[str], list[str]]:
        """
        Locate supported candidate files on the phone.

        Search narrowly for supported artifact filenames, plus images
        in approved shared-storage folders.
        """

        found = []
        warnings = []

        # Check files whose locations are stable across Android versions.
        for base in FIXED_FILES:

            for path in (
                base,
                *(base + suffix for suffix in SIDECARS)
            ):

                try:
                    if self._is_regular_file(path):
                        found.append(path)

                except PhoneError:
                    # The candidate may be absent or inaccessible.
                    pass

        # App package names and internal layouts vary between Android
        # versions. Search only for supported filenames in data roots.
        search_names = tuple(
            name + suffix
            for name in DISCOVERABLE_FILES
            for suffix in ("", *SIDECARS)
        )
        name_expression = " -o ".join(
            f"-name {shlex.quote(name)}"
            for name in search_names
        )

        for root in DISCOVERY_ROOTS:
            usage_expression = (
                " -o -path '*/usagestats/*'"
                if root == "/data/system"
                else ""
            )
            script = (
                f"find {shlex.quote(root)} -maxdepth 12 "
                f"-type f \\( {name_expression}"
                f"{usage_expression} \\) "
                " -print 2>&1 | head -n 501"
            )

            try:
                listing = self._text(
                    script,
                    timeout=60
                ).splitlines()

                if len(listing) > 500:
                    warnings.append(
                        f"Artifact listing truncated: {root}"
                    )

                if any(
                    line.startswith("find:")
                    or "Permission denied" in line
                    for line in listing
                ):
                    warnings.append(
                        f"Artifact directory scan incomplete: {root}"
                    )

                found.extend(
                    path for path in listing
                    if allowed_phone_path(path)
                )

            except PhoneError:
                warnings.append(
                    f"Artifact directory not accessible: {root}"
                )

        # Search selected media directories, not the entire phone.
        for base in MEDIA_DIRS:

            try:
                listing = self._text(
                    f"find {shlex.quote(base)} "
                    "-maxdepth 5 -type f | head -n 1001",
                    timeout=45
                ).splitlines()

                if len(listing) > 1000:
                    warnings.append(
                        f"Media listing truncated: {base}"
                    )

                found.extend(
                    p for p in listing[:1000]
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
                    stderr=subprocess.PIPE,
                    timeout=120,
                    check=True
                )

            except subprocess.TimeoutExpired:
                raise PhoneError(
                    "Selected USB file transfer timed out"
                ) from None
            except subprocess.CalledProcessError as exc:
                stderr = exc.stderr or b""
                detail = (
                    stderr.decode("utf-8", "replace")
                    if isinstance(stderr, bytes) else str(stderr)
                )
                detail = " ".join(detail.split())[:400]
                raise PhoneError(
                    "Selected USB file transfer failed"
                    + (": " + detail if detail else " (adb returned an error)")
                ) from None
            except OSError as exc:
                raise PhoneError(
                    "Selected USB file transfer failed "
                    f"({type(exc).__name__})"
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
                # Check existence and final-component symlink status.
                if not self._is_regular_file(remote):
                    raise PhoneError(
                        "Selected source file is missing or not a regular file"
                    )

                quoted = shlex.quote(remote)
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
