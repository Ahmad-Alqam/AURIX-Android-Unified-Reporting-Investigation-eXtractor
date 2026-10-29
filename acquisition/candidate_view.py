"""Build a bounded, verified ALEAPP *triage* view from imported candidate files.

The original evidence is never modified or hard-linked.  Every staged file is a
fresh verified copy, except where two corresponding Android alias paths have
identical SHA-256, size and mtime: those two *working copies* may be hard-linked.
This is a reduced parser input and must NEVER be called a full examination.
"""

import json
import os
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from integrity.integrity_verification import IntegrityError, sha256_file
from .source_consistency import _safe_candidate


class CandidateViewError(Exception):
    """Unsafe, inconsistent, or oversized candidate input view."""


@dataclass(frozen=True)
class CandidateViewResult:
    path: Path
    report: dict


def _alias_key(relative: str) -> tuple[str, str] | None:
    """Canonical relative name for Android's primary-user app-data alias."""
    if relative.startswith("data/"):
        return ("data", relative[5:])
    if relative.startswith("user/0/"):
        return ("user0", relative[7:])
    return None


def build_candidate_view(
    manifest_path: Path,
    source_root: Path,
    *,
    categories: Iterable[str] | None = None,
    max_input_mb: int = 2048,
    use_working_hardlinks: bool = True,
) -> CandidateViewResult:
    """Create a verified limited ALEAPP input view in the current case run.

    No other data sources are added implicitly. SQLite sidecars that are in the
    inventory are retained. ALEAPP plugins may require other non-inventoried
    files, so normalizing the resulting report as exhaustive is prohibited.
    """
    if max_input_mb <= 0:
        raise ValueError("Candidate view budget must be positive")
    path = Path(manifest_path)
    with path.open("r", encoding="utf-8") as f:
        manifest = json.load(f)
    if manifest.get("source_type") != "imported_directory":
        raise CandidateViewError("Candidate view requires an imported-directory manifest")
    root = Path(source_root).resolve(strict=True)
    run = path.parent.resolve(strict=True)
    if root == run or root in run.parents or run in root.parents:
        raise CandidateViewError("Evidence and workspace may not overlap")
    view = run / "aleapp-input-view"
    requested = set(categories or ())
    candidates = [r for r in manifest.get("records", [])
                  if not requested or requested.intersection(r.get("categories", []))]
    if not candidates:
        raise CandidateViewError("No candidate files match the selected categories")
    # The dataset importer must already have successfully hashed every file.
    for r in candidates:
        if r.get("status") != "hashed_baseline" or not r.get("sha256"):
            raise CandidateViewError("View cannot include unverified candidate files")
    budget = max_input_mb * 1024 * 1024
    logical_bytes = sum(int(r.get("size_bytes", -1)) for r in candidates)
    if logical_bytes > budget:
        raise CandidateViewError("Selected logical input exceeds the configured staging budget")
    # Reserve room for the *selected* files, not the configured ceiling. ALEAPP
    # uses a separate output budget and disk-space monitor once processing starts.
    if shutil.disk_usage(run).free < logical_bytes + 256 * 1024 * 1024:
        raise CandidateViewError("Insufficient free disk space for selected candidate files")

    view.mkdir(exist_ok=False)
    originals: dict[tuple[str, str], tuple[Path, str, int, int]] = {}
    total_files = 0
    bytes_copied = 0
    linked_files = 0
    linked_bytes = 0
    try:
        for record in sorted(candidates, key=lambda r: r["source_path"]):
            relative = record["source_path"]
            original = _safe_candidate(root, relative)
            expected_hash = record["sha256"].lower()
            expected_size = int(record["size_bytes"])
            source_stat = original.stat()
            if source_stat.st_size != expected_size:
                raise CandidateViewError("Candidate size changed before staging: " + relative)
            output = view.joinpath(*relative.split("/"))
            output.parent.mkdir(parents=True, exist_ok=True)
            if output.exists() or output.is_symlink():
                raise CandidateViewError("Duplicate or unsafe destination in candidate view")
            alias = _alias_key(relative)
            counterpart = None
            if use_working_hardlinks and alias:
                other = "user0" if alias[0] == "data" else "data"
                counterpart = originals.get((other, alias[1]))
            if (counterpart and counterpart[1] == expected_hash
                    and counterpart[2] == expected_size
                    and counterpart[3] == source_stat.st_mtime_ns):
                # Verify the *other* alias source, not merely its manifest hash.
                real_hash, real_size = sha256_file(original, expected_size)
                if real_hash.lower() != expected_hash or real_size != expected_size:
                    raise CandidateViewError("Alias source hash changed: " + relative)
                try:
                    os.link(counterpart[0], output)
                except OSError:
                    # Some filesystems forbid hardlinks; retain both copies.
                    shutil.copy2(original, output, follow_symlinks=False)
                    digest, size = sha256_file(output, expected_size)
                    if digest.lower() != expected_hash or size != expected_size:
                        raise CandidateViewError("Staged candidate verification failed: " + relative)
                    bytes_copied += expected_size
                else:
                    linked_files += 1
                    linked_bytes += expected_size
            else:
                # Verify a private copy, never make a hardlink to original evidence.
                shutil.copy2(original, output, follow_symlinks=False)
                digest, size = sha256_file(output, expected_size)
                if digest.lower() != expected_hash or size != expected_size:
                    raise CandidateViewError("Staged candidate verification failed: " + relative)
                bytes_copied += expected_size
            # The working input is a parser-only derivative, not writable
            # evidence. No staged file is hard-linked to the original source.
            os.chmod(output, 0o444)
            if bytes_copied > budget:
                raise CandidateViewError("Candidate view exceeded copy budget")
            if alias:
                originals[alias] = (output, expected_hash, expected_size, source_stat.st_mtime_ns)
            total_files += 1
    except Exception:
        # Preserve the partial view for audit; AURIX must refuse to parse it.
        raise
    report = {
        "mode": "candidate_view_limited_triage",
        "path": view.relative_to(run).as_posix(),
        "selected_categories": sorted(requested) if requested else "all_discovered_candidates",
        "staged_files": total_files,
        "logical_bytes": logical_bytes,
        "physically_copied_bytes": bytes_copied,
        "hardlinked_working_alias_files": linked_files,
        "working_alias_bytes_saved": linked_bytes,
        "maximum_staging_mib": max_input_mb,
        "source_preserved": True,
        "coverage": "limited_to_AURIX_discovered_and_hashed_candidates",
        "warning": ("Not a full filesystem analysis. ALEAPP plugins may require "
                    "unselected supporting files and may report fewer artifacts."),
    }
    return CandidateViewResult(path=view, report=report)
