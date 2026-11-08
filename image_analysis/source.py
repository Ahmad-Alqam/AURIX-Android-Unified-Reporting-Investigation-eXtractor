"""Resolve eligible manifest images into safe, read-only local paths.

Never scan ALEAPP-generated report images as original evidence. Only images
identified in the acquisition manifest qualify for this version.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat

EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp", ".heic", ".gif", ".bmp"}
HEX64 = re.compile(r"[a-fA-F0-9]{64}\Z")


class SourceError(RuntimeError):
    pass


def locate_run(path: Path) -> Path:
    path = Path(path).expanduser().resolve(strict=True)
    if path.is_file():
        raise SourceError("--run-dir must be a case/run directory, not a file")
    if (path / "manifest.json").is_file():
        return path
    runs = sorted(p for p in path.iterdir()
                  if p.is_dir() and not p.is_symlink() and
                  p.name.startswith("run-") and (p / "manifest.json").is_file())
    if len(runs) != 1:
        raise SourceError(
            f"Expected one run-* with manifest.json under {path}; found {len(runs)}. "
            "Pass the exact run-* directory with --run-dir."
        )
    return runs[0].resolve(strict=True)


def load_manifest(run: Path):
    with (run / "manifest.json").open("r", encoding="utf-8") as f:
        m = json.load(f)
    if not isinstance(m, dict) or not isinstance(m.get("records"), list):
        raise SourceError("Invalid manifest records")
    if m.get("case_id") != run.parent.name or m.get("run_id") != run.name:
        raise SourceError("Manifest case/run identifiers differ from directory")
    if m.get("source_type") not in {"rooted_usb", "imported_directory"}:
        raise SourceError("Unsupported manifest source_type")
    return m


def relative_parts(value: str):
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise SourceError("Unsafe source path")
    raw = PurePosixPath(value)
    if raw.is_absolute() or value.startswith("/") or ":" in value:
        raise SourceError("Source path must be relative")
    parts = value.split("/")
    if any(p in {"", ".", ".."} for p in parts):
        raise SourceError("Non-normalized or traversing source path")
    return parts


def safe_resolve(root: Path, relative: str):
    """Reject linked path components and prevent escaping the chosen root."""
    if not root.is_dir() or root.is_symlink():
        raise SourceError("Evidence root must be an existing, non-linked directory")
    parts = relative_parts(relative)
    candidate = root
    for index, part in enumerate(parts):
        candidate = candidate / part
        try:
            st = candidate.lstat()
        except OSError as exc:
            raise SourceError("Image unavailable") from exc
        attrs = getattr(st, "st_file_attributes", 0) or 0
        is_reparse = bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0))
        if stat.S_ISLNK(st.st_mode) or is_reparse:
            raise SourceError("Symbolic link or reparse point rejected")
        if index < len(parts) - 1 and not stat.S_ISDIR(st.st_mode):
            raise SourceError("Non-directory path component")
        if index == len(parts) - 1 and not stat.S_ISREG(st.st_mode):
            raise SourceError("Image is not a regular file")
    resolved = candidate.resolve(strict=True)
    if not resolved.is_relative_to(root):
        raise SourceError("Image path escapes evidence root")
    return resolved


def sha256_bounded(path: Path, max_size_bytes: int):
    """Reuse AURIX's hardened SHA-256/size/reparse-point verification."""
    from integrity.integrity_verification import sha256_file
    return sha256_file(path, max_size_bytes)


def image_candidates(manifest):
    for record in manifest["records"]:
        if not isinstance(record, dict):
            continue
        source_path = record.get("source_path")
        if not isinstance(source_path, str):
            continue
        if PurePosixPath(source_path).suffix.lower() not in EXTENSIONS:
            continue
        yield record


def resolve_image(run: Path, root: Path | None, manifest: dict, record: dict):
    expected_hash = record.get("sha256")
    if not isinstance(expected_hash, str) or not HEX64.fullmatch(expected_hash):
        raise SourceError("Missing verified candidate SHA-256 baseline")
    expected_size = record.get("size_bytes")
    if not isinstance(expected_size, int) or expected_size < 0:
        raise SourceError("Missing candidate file size")
    if manifest["source_type"] == "rooted_usb":
        if record.get("status") != "collected":
            raise SourceError("USB image was not collected")
        rel = record.get("local_path")
        if not isinstance(rel, str) or not rel.startswith("collected/"):
            raise SourceError("USB manifest missing safe collected image path")
        location = safe_resolve(run, rel)
    else:
        if record.get("status") != "hashed_baseline":
            raise SourceError("Imported image was not hashed")
        if root is None:
            raise SourceError("Original extraction directory required: --evidence-root")
        location = safe_resolve(root, record["source_path"])
    return location, expected_hash.lower(), expected_size
