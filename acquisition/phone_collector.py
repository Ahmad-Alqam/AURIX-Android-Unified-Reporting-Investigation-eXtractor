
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
    "/sdcard/Movies",
    "/sdcard/.Trash",
    "/sdcard/WhatsApp",
    "/sdcard/Telegram",
    "/sdcard/DCIM/.thumbnails",
    "/sdcard/Pictures/.thumbnails",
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

# Android app-private storage. Unlike the narrow system artifact inventory,
# these locations are discovered by content type. Cache/code_cache and
# executables are excluded so collection remains selective and bounded.
APP_PRIVATE_ROOTS = (
    "/data/user/0",
    "/data/user_de/0",
)
APP_EXTERNAL_ROOT = "/sdcard/Android/data"
APP_SCAN_ROOTS = (*APP_PRIVATE_ROOTS, APP_EXTERNAL_ROOT)
APP_SCAN_LIMIT = 7000  # per root; a truncated scan is recorded in warnings

PACKAGE_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+\Z")
APP_DATABASE_EXTS = (".db", ".db3", ".sqlite", ".sqlite3", ".realm")
APP_CONFIG_EXTS = (".xml", ".json")
APP_WEBVIEW_FILES = frozenset({"history", "cookies", "web data", "login data"})
APP_MEDIA_EXTS = frozenset(IMAGES) | frozenset({
    ".gif", ".mp4", ".m4v", ".mov", ".3gp", ".webm", ".mkv",
    ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".wav", ".flac", ".amr"
})
DISCORD_COLLECTION_ROOTS = (
    "/data/user/0/com.discord/files",
    "/data/user/0/com.discord/cache",
    "/data/user_de/0/com.discord/files",
    "/data/user_de/0/com.discord/cache",
)
DISCORD_CACHE_LIMIT = 750
# Targeted image/media acquisition from recognized messaging app packages.
# Discovery can still be incomplete; selected files are integrity-hashed.
APP_MEDIA_FOCUS_PACKAGES = (
    'com.discord', 'com.snapchat.android', 'com.whatsapp', 'com.whatsapp.w4b',
    'org.telegram.messenger', 'org.thunderdog.challegram',
    'com.instagram.android', 'com.facebook.orca',
)
APP_MEDIA_CACHE_LIMIT = 900  # per package/directory; truncation is a warning
MEDIA_FOCUS_ROOTS = (
    '/sdcard/Android/media/com.whatsapp',
    '/sdcard/Android/media/com.whatsapp.w4b',
    '/sdcard/Android/media/org.telegram.messenger',
    '/sdcard/Android/media/com.snapchat.android',
    '/sdcard/Android/media/com.instagram.android',
    '/sdcard/Android/media/com.facebook.orca',
    '/sdcard/Android/media/com.discord',
)
CACHE_MEDIA_DIRS = frozenset({'image', 'images', 'image_cache', 'imagecache',
    'media', 'thumbnail', 'thumbnails', 'thumbs', 'photos', 'pictures',
    'avatars', 'stickers', 'stories', 'attachments', 'glide', 'coil',
    'picasso', 'diskcache', 'disk_cache'})
HASHED_CACHE_NAME = re.compile(r'[0-9a-fA-F]{16,64}(?:\.[01])?\Z')
TRASH_FILE_NAME = re.compile(r'(?:\.trashed-|trashed-|\.pending-)[^/]{1,220}\Z', re.I)

DISCORD_CACHE_PREFIXES = (
    "store_messages_cache_v", "store_channels_cache_v",
    "store_guilds_cache_v", "store_users_cache_v",
    "store_message", "discord_message", "message_cache"
)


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
        and len(path[len(base) + 1:].split("/")) <= 10
        and (Path(path).suffix.lower() in APP_MEDIA_EXTS
             or TRASH_FILE_NAME.fullmatch(posixpath.basename(path)) is not None
             or ('/.thumbnails/' in path and
                 HASHED_CACHE_NAME.fullmatch(posixpath.basename(path)) is not None))
        for base in MEDIA_DIRS
    )


def allowed_app_data_path(path: str) -> bool:
    """Allow only selected app artifacts in rooted Android app storage.

    This is intentionally separate from allowed_phone_path(), preserving
    the original narrow system-file policy. A package path alone never
    grants permission to copy caches, executable code, or arbitrary files.
    """
    if (
        not ALLOWED_CHARS.fullmatch(path)
        or posixpath.normpath(path) != path
        or "//" in path
        or "/./" in path
    ):
        return False

    for root in APP_SCAN_ROOTS:
        if not path.startswith(root + "/"):
            continue

        tail = path[len(root) + 1:].split("/")
        if len(tail) < 3 or len(tail) > 11:
            return False
        package, directory, *relative = tail
        if not PACKAGE_NAME.fullmatch(package) or not relative:
            return False
        if any(not component or component in {".", ".."} for component in tail):
            return False
        if any(part.lower() in {"code_cache", "lib", "tmp", "temp"}
               for part in relative[:-1]):
            return False

        filename = relative[-1].lower()
        # Treat SQLite sidecars as part of the same source database.
        base = filename
        for suffix in SIDECARS:
            if base.endswith(suffix):
                base = base[:-len(suffix)]
                break
        is_db = base.endswith(APP_DATABASE_EXTS) or base in APP_WEBVIEW_FILES

        if root == APP_EXTERNAL_ROOT:
            # Android/data/<package>/files/ may hold shared app data and media.
            if directory != "files": return False
            return (is_db or filename.endswith(APP_CONFIG_EXTS)
                    or Path(filename).suffix.lower() in APP_MEDIA_EXTS
                    or (package in APP_MEDIA_FOCUS_PACKAGES and
                        any(part.lower() in CACHE_MEDIA_DIRS for part in relative[:-1])
                        and HASHED_CACHE_NAME.fullmatch(filename) is not None))

        # Older Discord builds stored recoverable message-related data as
        # versioned cache files without a standard database extension. Only
        # select named cache candidates: never indiscriminately copy cache.
        if package == "com.discord" and directory in {"files", "cache"}:
            if filename.startswith(DISCORD_CACHE_PREFIXES):
                return True
        if package in APP_MEDIA_FOCUS_PACKAGES and directory in {"cache", "files", "no_backup", "app_webview"}:
            # Recognizable media files and hashed entries in specifically
            # media-related folders; never indiscriminately copy caches.
            if Path(filename).suffix.lower() in APP_MEDIA_EXTS:
                return True
            if any(part.lower() in CACHE_MEDIA_DIRS for part in relative[:-1]):
                if (HASHED_CACHE_NAME.fullmatch(filename)
                        or filename.endswith(('.bin','.dat','.cache','.blob','.thumb','.img','.0','.1','.zip','.gz'))):
                    return True
            if directory == 'cache' and HASHED_CACHE_NAME.fullmatch(filename):
                return True
        if directory == "databases":
            return is_db
        if directory == "shared_prefs":
            return len(relative) == 1 and filename.endswith(".xml")
        if directory in {"files", "no_backup", "app_webview"}:
            return (is_db or filename.endswith(APP_CONFIG_EXTS)
                    or Path(filename).suffix.lower() in APP_MEDIA_EXTS)
        # Data under other app-managed buckets can contain SQLite databases.
        if directory.startswith("app_"):
            return is_db
        return False

    return False


def collectable_phone_path(path: str) -> bool:
    """Union of the fixed artifact allowlist and selected private app data."""
    return allowed_phone_path(path) or allowed_app_data_path(path)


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

        # App-private discovery can produce thousands of short paths. Keep
        # response memory bounded, while allowing larger *listing* results.
        if len(result.stdout) > 2_000_000:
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

        Search supported system artifacts, app-private databases and
        shared preferences, and image files from approved storage roots.
        This is not a full filesystem image.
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
                f"if test -d {shlex.quote(root)}; then "
                f"find {shlex.quote(root)} -maxdepth 12 "
                f"-type f \\( {name_expression}"
                f"{usage_expression} \\) "
                " -print 2>&1 | head -n 501; fi"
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
                    f"if test -d {shlex.quote(base)}; then "
                    f"find {shlex.quote(base)} -maxdepth 5 -type f "
                    "-print 2>&1 | head -n 1001; fi",
                    timeout=45
                ).splitlines()

                if len(listing) > 1000:
                    warnings.append(
                        f"Media listing truncated: {base}"
                    )

                if any(p.startswith("find:") or "Permission denied" in p for p in listing):
                    warnings.append(f"Media directory scan incomplete: {base}")
                found.extend(
                    p for p in listing[:1000]
                    if allowed_phone_path(p)
                )

            except PhoneError:
                warnings.append(
                    f"Media directory not accessible: {base}"
                )

        # Important: this targeted scan runs BEFORE the generic per-root cap.
        # Otherwise popular system apps may exhaust that cap before Discord.
        # Only named Discord caches are retained; never copy entire caches.
        # Filter BY FILENAME ON DEVICE before the output cap. Previously an
        # unrelated 750-entry cache could exhaust the cap ahead of all selected
        # message-cache candidates, creating a silent false-negative inventory.
        discord_names = " -o ".join(
            "-name " + shlex.quote(prefix + "*")
            for prefix in DISCORD_CACHE_PREFIXES
        )
        for root in DISCORD_COLLECTION_ROOTS:
            try:
                paths = self._text(
                    f"if test -d {shlex.quote(root)}; then "
                    f"find {shlex.quote(root)} -maxdepth 7 -type f "
                    f"\\( {discord_names} \\) "
                    f"-print 2>&1 | head -n {DISCORD_CACHE_LIMIT + 1}; fi",
                    timeout=60
                ).splitlines()
                if len(paths) > DISCORD_CACHE_LIMIT:
                    warnings.append(f"Discord cache listing truncated: {root}")
                scan_errors = [" ".join(p.split())[:180] for p in paths
                               if p.startswith("find:") or "Permission denied" in p]
                if scan_errors:
                    warnings.append(f"Discord cache not fully accessible: {root}")
                    # Preserve actionable paths/error codes, not only a vague
                    # warning. At most 3 details, no file content or ADB stdout
                    # from successful file reads is recorded here.
                    warnings.extend(f"Discord scan diagnostic: {msg}"
                                    for msg in scan_errors[:3])
                found.extend(p for p in paths[:DISCORD_CACHE_LIMIT]
                             if allowed_app_data_path(p)
                             and Path(p).name.casefold().startswith(DISCORD_CACHE_PREFIXES))
            except PhoneError:
                warnings.append(f"Discord cache listing unavailable: {root}")

        # Targeted usage statistics and Firefox discovery: these artifacts
        # must not be hidden by a global discovery cap. This discovers only
        # allowlisted regular files; absence is not evidence of nonexistence.
        targeted_roots = (
            ("Android usage statistics", "/data/system/usagestats", 800,
             "-type f"),
            ("Firefox profile databases", "/data/user/0/org.mozilla.firefox", 400,
             r"-type f \( -name 'places.sqlite*' -o -name 'cookies.sqlite*' "
             r"-o -name 'formhistory.sqlite*' \)"),
            ("Firefox device-encrypted databases", "/data/user_de/0/org.mozilla.firefox", 250,
             r"-type f \( -name 'places.sqlite*' -o -name 'cookies.sqlite*' "
             r"-o -name 'formhistory.sqlite*' \)"),
        )
        for label, base, cap, expression in targeted_roots:
            script = (f"if test -d {shlex.quote(base)}; then "
                      f"find {shlex.quote(base)} -maxdepth 10 {expression} "
                      f"-print 2>&1 | head -n {cap + 1}; fi")
            try:
                lines = self._text(script, timeout=65).splitlines()
                if len(lines) > cap:
                    warnings.append(f"{label} discovery truncated: {base}")
                errors = [" ".join(x.split())[:160] for x in lines
                          if x.startswith("find:") or "Permission denied" in x]
                if errors:
                    warnings.append(f"{label} discovery incomplete: {base}")
                    warnings.extend(f"{label} diagnostic: {e}" for e in errors[:2])
                found.extend(x for x in lines[:cap] if collectable_phone_path(x))
            except PhoneError as exc:
                warnings.append(f"{label} discovery unavailable: {base}: "
                                + " ".join(str(exc).split())[:120])

        # Deep app-media targeted scans. Keep these before the general cap
        # so popular system packages do not hide WhatsApp/Snapchat media.
        for app_root in APP_PRIVATE_ROOTS:
            for package in APP_MEDIA_FOCUS_PACKAGES:
                for bucket in ('cache', 'files', 'app_webview'):
                    base = f'{app_root}/{package}/{bucket}'
                    try:
                        entries = self._text(
                            f"if test -d {shlex.quote(base)}; then "
                            f"find {shlex.quote(base)} -maxdepth 8 -type f "
                            f"-print 2>&1 | head -n {APP_MEDIA_CACHE_LIMIT + 1}; fi",
                            timeout=65).splitlines()
                        if len(entries) > APP_MEDIA_CACHE_LIMIT:
                            warnings.append(f'App-media scan truncated: {base}')
                        if any(x.startswith('find:') or 'Permission denied' in x for x in entries):
                            warnings.append(f'App-media directory scan incomplete: {base}')
                        found.extend(x for x in entries[:APP_MEDIA_CACHE_LIMIT]
                                     if allowed_app_data_path(x))
                    except PhoneError:
                        warnings.append(f'App-media scan unavailable: {base}')

        for base in MEDIA_FOCUS_ROOTS:
            try:
                entries = self._text(
                    f"if test -d {shlex.quote(base)}; then "
                    f"find {shlex.quote(base)} -maxdepth 10 -type f "
                    "-print 2>&1 | head -n 3501; fi", timeout=75).splitlines()
                if len(entries) > 3500:
                    warnings.append(f'App shared-media scan truncated: {base}')
                found.extend(x for x in entries[:3500] if allowed_phone_path(x))
            except PhoneError:
                warnings.append(f'App shared-media scan unavailable: {base}')

        # App-private databases and selected configuration files are not
        # identifiable from the historical fixed-filename list. Discover
        # them by *structure and format*, never by guessing file paths.
        # find uses its default -P behavior (no symlink traversal).
        # Do not walk ordinary caches, executable libraries, or temporary directories.
        app_expression = (
            r"\( -type d \( -name cache -o -name code_cache "
            r"-o -name lib -o -name tmp -o -name temp \) -prune \) -o "
            r"\( -type f \( -path '*/databases/*' "
            "-o -path '*/shared_prefs/*' "
            "-o -name '*.db' -o -name '*.db3' "
            "-o -name '*.sqlite' -o -name '*.sqlite3' "
            "-o -name '*.realm' -o -name '*-wal' "
            "-o -name '*-shm' -o -name '*-journal' "
            "-o -name '*.xml' -o -name '*.json' "
            "-o -name '*.jpg' -o -name '*.jpeg' "
            "-o -name '*.png' -o -name '*.webp' -o -name '*.heic' "
            "-o -name '*.mp4' -o -name '*.mov' -o -name '*.m4a' "
            "-o -name '*.mp3' -o -name '*.opus' -o -name '*.ogg' "
            "-o -name 'History' -o -name 'Cookies' "
            r"-o -name 'Web Data' -o -name 'Login Data' \) "
            r"-print \)"
        )
        for root in APP_SCAN_ROOTS:
            script = (
                f"find {shlex.quote(root)} -maxdepth 11 "
                f"{app_expression} 2>&1 | head -n {APP_SCAN_LIMIT + 1}"
            )
            try:
                lines = self._text(script, timeout=120).splitlines()
            except PhoneError:
                warnings.append(f"App-data scan unavailable: {root}")
                continue

            if len(lines) > APP_SCAN_LIMIT:
                warnings.append(f"App-data listing truncated: {root}")
            if any(line.startswith("find:") or "Permission denied" in line
                   for line in lines):
                warnings.append(f"App-data scan incomplete: {root}")
            found.extend(path for path in lines[:APP_SCAN_LIMIT]
                         if allowed_app_data_path(path))

        # Remove duplicate paths while maintaining order. Prioritize the
        # original system/media candidates, then app-private artifacts.
        return (
            list(dict.fromkeys(
                p for p in found
                if collectable_phone_path(p)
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
        excluded_by_policy = 0

        budget = max_total_mb * 1024 * 1024
        file_limit = max_file_mb * 1024 * 1024

        for remote in paths:
            if not collectable_phone_path(remote):
                raise PhoneError("Discovery returned a disallowed device path")

            categories = classify(remote)
            if allowed_app_data_path(remote):
                categories = sorted(set(categories) | {"app_private_data"})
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

                if expected > file_limit or expected > budget:
                    # These are explicitly OUTSIDE the selected acquisition
                    # scope, not a failed hash verification. Retain the
                    # exclusion in the manifest instead of silently dropping
                    # it, and allow ALEAPP to parse the successfully collected
                    # subset. Actual transfer/integrity failures still block.
                    excluded_by_policy += 1
                    record["status"] = "excluded_size_policy"
                    record["reason"] = (
                        "per_file_limit" if expected > file_limit
                        else "remaining_total_budget"
                    )
                    record["size_bytes"] = expected

                else:
                    # SQLite -wal/-shm/-journal sources are volatile on a live
                    # phone. Retry ONLY those files using a new size/hash check
                    # on each attempt. Never mark a mismatched copy collected;
                    # repeated failures remain explicit in the manifest.
                    volatile = remote.endswith(SIDECARS)
                    max_attempts = 3 if volatile else 1
                    last_problem = None
                    for attempt in range(1, max_attempts + 1):
                        record["capture_attempts"] = attempt
                        partial.unlink(missing_ok=True)
                        if attempt > 1:
                            if not self._is_regular_file(remote):
                                last_problem = "SQLite sidecar disappeared while retrying"
                                break
                            size_text = self._text(f"stat -c %s {quoted}").strip()
                            if not size_text.isdecimal():
                                last_problem = "SQLite sidecar size became unavailable"
                                break
                            expected = int(size_text)
                            if expected > file_limit or expected > budget:
                                last_problem = "SQLite sidecar size exceeds collection limit on retry"
                                break
                        # Before/after remote hashes help detect a live-file
                        # rewrite even when the captured byte count is stable.
                        before_hash = ""
                        if volatile:
                            try:
                                before_hash = self._text(f"sha256sum {quoted}", timeout=120).split()[0]
                            except (PhoneError, IndexError):
                                pass
                        self._copy_bounded(remote, partial, expected)
                        local_hash, size = sha256_file(partial, file_limit + 1)
                        if size != expected:
                            last_problem = "Source changed size during acquisition"
                            if attempt < max_attempts:
                                continue
                            break
                        try:
                            remote_hash = self._text(f"sha256sum {quoted}", timeout=120).split()[0]
                        except (PhoneError, IndexError):
                            remote_hash = ""
                        if HASH.fullmatch(remote_hash):
                            if remote_hash.lower() != local_hash:
                                last_problem = "Source hash does not match captured bytes"
                                if attempt < max_attempts:
                                    continue
                                break
                            if volatile and HASH.fullmatch(before_hash) and before_hash.lower() != local_hash:
                                last_problem = "SQLite sidecar changed between source hash checks"
                                if attempt < max_attempts:
                                    continue
                                break
                            verification = "source_hash_matched_after_copy"
                            if volatile and HASH.fullmatch(before_hash):
                                verification = "source_hash_matched_before_and_after_copy"
                        else:
                            # A live SQLite sidecar cannot safely be accepted
                            # without a remote hash: an accurate local hash
                            # alone would not prove a consistent transfer.
                            if volatile:
                                last_problem = "SQLite sidecar remote SHA-256 unavailable"
                                if attempt < max_attempts:
                                    continue
                                break
                            # For ordinary files retain an explicitly limited
                            # baseline-only status, never remote verification.
                            verification = "baseline_only"
                        if volatile and not HASH.fullmatch(before_hash):
                            last_problem = "SQLite sidecar pre-copy SHA-256 unavailable"
                            if attempt < max_attempts:
                                continue
                            break
                        os.replace(partial, destination)
                        budget -= size
                        record.update(
                            status="collected",
                            sha256=local_hash,
                            size_bytes=size,
                            verification=verification,
                            local_path=destination.relative_to(run).as_posix()
                        )
                        break
                    else:
                        # Defensively guard against an unexpected empty loop.
                        last_problem = last_problem or "No capture attempt succeeded"
                    if record["status"] != "collected":
                        raise PhoneError(
                            (last_problem or "Could not capture verified SQLite sidecar")
                            + (f" after {record['capture_attempts']} attempts" if volatile else "")
                        )

            except (
                OSError,
                IntegrityError,
                PhoneError
            ) as error:

                record["reason"] = type(error).__name__
                # Do not hide why a live-file transfer failed. Keep diagnostics
                # bounded and whitespace-normalized; never include file bytes.
                record["failure_detail"] = " ".join(str(error).split())[:240]

            finally:
                # Delete incomplete temporary transfers.
                partial.unlink(missing_ok=True)

            records.append(record)
            if len(records) % 25 == 0:
                collected_count = sum(r["status"] == "collected" for r in records)
                print(
                    f"[USB] {len(records)}/{len(paths)} candidates handled; "
                    f"{collected_count} files collected",
                    flush=True,
                )

        if excluded_by_policy:
            warnings.append(
                f"{excluded_by_policy} discovered candidate file(s) were "
                "excluded by the configured collection size/budget policy. "
                "They were NOT acquired or analyzed by ALEAPP."
            )

        failed_count = sum(row["status"] == "failed" for row in records)
        collected_count = sum(row["status"] == "collected" for row in records)
        if failed_count:
            warnings.append(
                f"PARTIAL USB ACQUISITION: {failed_count} discovered candidate "
                "file(s) failed collection. Inspect each 'failed' manifest record, "
                "including reason/failure_detail. These files were NOT acquired."
            )
            print(
                f"[USB] WARNING: {failed_count} file(s) were not collected; "
                "inspect failed records in manifest.json.", flush=True)

        # Report candidate categories that were not discovered.
        for category in CATEGORIES:

            if category not in seen:
                warnings.append(
                    "No candidate discovered for: " + category
                    + " (allowlisted scan only; not proof of absence)"
                )

        app_records = [record for record in records
                       if "app_private_data" in record["categories"]]
        app_packages = set()
        for record in app_records:
            source = record["source_path"]
            for root in APP_SCAN_ROOTS:
                if source.startswith(root + "/"):
                    app_packages.add(source[len(root) + 1:].split("/", 1)[0])
                    break
        print(
            f"App-private acquisition: {len(app_records)} candidates across "
            f"{len(app_packages)} package directories; "
            f"{sum(record['status'] == 'collected' for record in app_records)} collected; "
            f"{sum(record['status'] == 'excluded_size_policy' for record in app_records)} "
            "excluded by size/budget.",
            flush=True,
        )

        return write_manifest(
            run,
            "rooted_usb",
            records,
            warnings,
            acquisition_scope="selective_rooted_usb_including_app_private_data",
            scan_status=(
                "incomplete" if (failed_count or any(
                    "truncated" in warning.lower()
                    or "scan incomplete" in warning.lower()
                    or "not accessible" in warning.lower()
                    or "scan unavailable" in warning.lower()
                    or "discovery incomplete" in warning.lower()
                    or "discovery unavailable" in warning.lower()
                    or "not fully accessible" in warning.lower()
                    or "permission denied" in warning.lower()
                    for warning in warnings))
                else "completed"
            ),
            integrity_scope="selected_collected_files_sha256_only",
            scan_details={
                "collected_files": collected_count,
                "failed_candidate_files": failed_count,
                "app_private_candidate_files": len(app_records),
                "app_package_directories_with_candidates": len(app_packages),
                "app_private_collected_files": sum(
                    row["status"] == "collected" for row in app_records
                ),
                "excluded_size_policy_files": excluded_by_policy,
                "collection_status": (
                    "failed" if failed_count else
                    "partial_size_policy" if excluded_by_policy else "completed"
                ),
            },
            scope_note=(
                "Selective, non-atomic rooted acquisition of approved system, "
                "media, and app-private artifacts. Missing or unparsed data "
                "does not prove absence. Database snapshots may be inconsistent "
                "on a live device; ALEAPP support varies by application."
            ),
        )
