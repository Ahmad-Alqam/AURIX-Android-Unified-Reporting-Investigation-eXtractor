
"""Discover Android forensic artifacts and report directory scan errors."""

import os
import stat

from dataclasses import dataclass, field
from pathlib import Path

from integrity.integrity_verification import IntegrityError


# The 13 artifact categories supported by AURIX.
CATEGORIES = (
    "device_info",
    "call_history",
    "sms",
    "app_usage",
    "installed_apps",
    "chromium",
    "firefox",
    "wifi",
    "photos",
    "image_gps",
    "whatsapp",
    "telegram",
    "messenger",
)

IMAGES = {".jpg", ".jpeg", ".png", ".webp", ".heic"}


@dataclass
class ScanReport:
    """Track the status of a directory scan."""

    entries_seen: int = 0
    excluded_links: int = 0
    error_count: int = 0
    errors: list[dict[str, str]] = field(default_factory=list)
    limit_reached: bool = False

    def record_error(self, kind: str, location: str):
        """Record an error without allowing unlimited manifest growth."""

        self.error_count += 1

        # Store at most 25 detailed errors.
        # The total error count is still maintained.
        if len(self.errors) < 25:
            self.errors.append({
                "reason": kind,
                "relative_path": location
            })

    @property
    def status(self) -> str:
        """Determine whether the scan completed without errors."""

        return "incomplete" if self.error_count else "completed"


def classify(path: str) -> list[str]:
    """Identify possible artifact categories from a filename or path."""

    p = path.replace("\\", "/").lower()
    name = p.rsplit("/", 1)[-1]

    # Associate SQLite WAL, SHM and journal files with their database.
    for suffix in ("-wal", "-shm", "-journal"):
        if name.endswith(suffix):
            return classify(p[:-len(suffix)])

    found = set()

    # Recognize possible Android device/system information sources.
    if name in {"build.prop", "device_info.json"}:
        found.add("device_info")

    # Android persistent system properties are stored in a
    # binary Protocol Buffers file on supported Android versions.
    # Discovery does NOT guarantee that model, manufacturer,
    # or Android version information is available.
    if p in {
        "property/persistent_properties",
        "data/property/persistent_properties",
        "/data/property/persistent_properties"
    }:
        found.add("device_info")

    if name in {"contacts2.db", "calllog.db"}:
        found.add("call_history")

    if name in {"mmssms.db", "bugle_db"}:
        found.add("sms")

    if "/usagestats/" in "/" + p:
        found.add("app_usage")

    if name == "packages.xml":
        found.add("installed_apps")

    if name == "history" and (
        "chrome" in p or "chromium" in p
    ):
        found.add("chromium")

    if name == "places.sqlite" or (
        "firefox" in p and name.endswith(".sqlite")
    ):
        found.add("firefox")

    if name in {
        "wificonfigstore.xml",
        "wpa_supplicant.conf"
    }:
        found.add("wifi")

    if Path(name).suffix in IMAGES:
        found.update({"photos", "image_gps"})

    if "com.whatsapp/" in p or "/whatsapp/" in p:
        found.add("whatsapp")

    if (
        "org.telegram.messenger/" in p
        or "/telegram/" in p
    ):
        found.add("telegram")

    if "com.facebook.orca/" in p or (
        "messenger" in p
        and name.endswith((".db", ".sqlite"))
    ):
        found.add("messenger")

    return sorted(found)


def _is_link_or_reparse(path: Path) -> bool:
    """Reject symbolic links and Windows reparse points."""

    metadata = path.lstat()
    attributes = getattr(metadata, "st_file_attributes", 0)

    return (
        stat.S_ISLNK(metadata.st_mode)
        or bool(
            attributes & getattr(
                stat,
                "FILE_ATTRIBUTE_REPARSE_POINT",
                0
            )
        )
    )


def validate_directory(root: Path) -> None:
    """Require an existing, non-linked directory as evidence input."""

    root = Path(root)

    try:
        root_metadata = root.lstat()
    except OSError:
        raise IntegrityError(
            "Unable to inspect dataset directory"
        ) from None

    if (
        _is_link_or_reparse(root)
        or not stat.S_ISDIR(root_metadata.st_mode)
    ):
        raise IntegrityError(
            "Source must be a non-linked directory"
        )


def discover_directory(
    root: Path,
    max_entries: int = 500_000,
    report: ScanReport | None = None
):
    """
    Recursively discover candidate artifact files.

    Security:
    - Do not follow symbolic links or reparse points.
    - Track inaccessible directories and filesystem errors.
    - Limit the total number of scanned entries.
    - Record incomplete scans rather than hiding errors.

    The caller must fully consume this generator before checking
    report.status.
    """

    if max_entries <= 0:
        raise ValueError("max_entries must be positive")

    root = Path(root)

    if report is None:
        report = ScanReport()

    validate_directory(root)

    def relative_location(location: str | None) -> str:
        """Avoid recording absolute host paths in scan errors."""

        if not location:
            return "."

        try:
            return Path(location).relative_to(root).as_posix()

        except ValueError:
            return "<outside-root>"

    def on_walk_error(error: OSError):
        """
        Capture errors from os.walk().

        Without this callback, unreadable directories may be
        silently skipped.
        """

        report.record_error(
            type(error).__name__,
            relative_location(error.filename)
        )

    # Do not follow linked directories.
    for folder, dirs, filenames in os.walk(
        root,
        topdown=True,
        followlinks=False,
        onerror=on_walk_error
    ):

        safe_dirs = []

        # Examine subdirectories before traversing them.
        for dirname in dirs:

            report.entries_seen += 1

            if report.entries_seen > max_entries:
                report.limit_reached = True
                report.record_error(
                    "scan_limit_reached",
                    relative_location(folder)
                )
                return

            child = Path(folder) / dirname

            try:
                if _is_link_or_reparse(child):
                    report.excluded_links += 1
                else:
                    safe_dirs.append(dirname)

            except OSError as error:
                report.record_error(
                    type(error).__name__,
                    relative_location(str(child))
                )

        # Explicitly exclude unsafe or inaccessible subdirectories.
        dirs[:] = safe_dirs

        # Examine the files in the current directory.
        for filename in filenames:

            report.entries_seen += 1

            if report.entries_seen > max_entries:
                report.limit_reached = True
                report.record_error(
                    "scan_limit_reached",
                    relative_location(folder)
                )
                return

            candidate = Path(folder) / filename

            try:
                if _is_link_or_reparse(candidate):
                    report.excluded_links += 1
                    continue

            except OSError as error:
                report.record_error(
                    type(error).__name__,
                    relative_location(str(candidate))
                )
                continue

            relative = candidate.relative_to(root).as_posix()
            categories = classify(relative)

            if categories:
                yield candidate, relative, categories
