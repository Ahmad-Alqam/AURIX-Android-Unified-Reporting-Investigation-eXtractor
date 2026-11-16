"""Post-analysis verification of AURIX's previously hashed *candidate* files.

Pre/post matching baselines can detect changes but cannot establish an atomic
snapshot of a live source or cover files not selected by AURIX discovery.
"""

import json
import os
import stat
from pathlib import Path, PurePosixPath

from integrity.integrity_verification import IntegrityError, sha256_file
from .aleapp_runner import _write_json_atomic


def _safe_candidate(root: Path, relative: str) -> Path:
    """Reject traversal, symlinks and Windows reparse points in source paths."""
    p = PurePosixPath(relative)
    if (p.is_absolute() or not p.parts
            or any(part in ("", ".", "..") for part in p.parts)
            or "\\" in relative or ":" in relative):
        raise IntegrityError("Unsafe manifest relative path")
    candidate = root
    for part in p.parts:
        candidate = candidate / part
        details = candidate.lstat()
        attr = getattr(details, "st_file_attributes", 0)
        if (stat.S_ISLNK(details.st_mode)
                or attr & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise IntegrityError("Source path contains a symlink or reparse point")
    if not stat.S_ISREG(candidate.lstat().st_mode):
        raise IntegrityError("Source artifact is not a regular file")
    return candidate


def verify_candidate_baselines(manifest_path: Path, *, source: Path | None = None) -> dict:
    """Rehash all baseline-covered candidates, summarize mismatches securely.

    For imports, source is the root of the imported extraction. For rooted USB
    copies, local_path values are relative to the case run directory.
    """
    manifest_path = Path(manifest_path)
    with manifest_path.open("r", encoding="utf-8") as f:
        manifest = json.load(f)
    run = manifest_path.parent
    is_import = manifest.get("source_type") == "imported_directory"
    if is_import and source is None:
        raise ValueError("Imported evidence requires its original source root")
    root = Path(source).resolve() if is_import else run.resolve()
    result = {
        "scope": "aurix_hashed_candidates_only",
        "checked": 0,
        "matched": 0,
        "changed_or_unavailable": 0,
        "uncovered_candidate_records": 0,
        "error_paths": [],
        "status": "completed",
        "note": (
            "Matching before/after hashes do not establish an atomic "
            "snapshot and do not cover other files consumed by ALEAPP."
        ),
    }
    for record in manifest.get("records", []):
        expected = record.get("sha256")
        key = "source_path" if is_import else "local_path"
        if not expected or record.get("status") not in ("hashed_baseline", "collected"):
            result["uncovered_candidate_records"] += 1
            continue
        result["checked"] += 1
        relative = record.get(key, "")
        try:
            path = _safe_candidate(root, relative)
            expected_bytes = int(record["size_bytes"])
            if expected_bytes < 0:
                raise IntegrityError("Invalid recorded file size")
            digest, length = sha256_file(path, expected_bytes)
            if digest.lower() != expected.lower() or length != expected_bytes:
                raise IntegrityError("Candidate baseline differs from its post-analysis hash")
        except (OSError, IntegrityError, TypeError, ValueError):
            result["changed_or_unavailable"] += 1
            if len(result["error_paths"]) < 25:
                result["error_paths"].append(relative)
        else:
            result["matched"] += 1
    # An uncollected/excluded candidate cannot fail a hash comparison: it has
    # no acquired bytes to compare. Never report a changed source when only
    # acquisition *coverage* was partial. Preserve the actual mismatch count.
    if result["changed_or_unavailable"]:
        result["status"] = "changed_or_unavailable"
    elif result["uncovered_candidate_records"]:
        result["status"] = "verified_partial_coverage"
    result["collected_hashes_verified"] = (
        result["checked"] > 0 and result["changed_or_unavailable"] == 0
    )
    result["full_candidate_coverage"] = result["uncovered_candidate_records"] == 0
    manifest["post_analysis_integrity"] = result
    if result["changed_or_unavailable"]:
        manifest.setdefault("warnings", []).append(
            "Post-analysis integrity verification detected changed/unavailable candidate files"
        )
    _write_json_atomic(manifest_path, manifest)
    return result
