"""Conservative post-run deduplication of ALEAPP *generated* app-data aliases.

Only processed copies in ALEAPP_Output_*/data/{data,user/0} are considered.
Original evidence and AURIX acquisition records are never modified. Two files
are linked only if both their full SHA-256 and metadata match. This is an
explicit opt-in, offline operation; it does not reduce ALEAPP's peak disk use.
"""

import hashlib
import json
from datetime import datetime, timezone
import os
import stat
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from .aleapp_runner import AleappError, _write_json_atomic


@dataclass
class DedupSummary:
    mode: str
    matching_relative_paths: int = 0
    eligible_verified_pairs: int = 0
    bytes_potentially_saved: int = 0
    pairs_hardlinked: int = 0
    bytes_saved: int = 0
    already_linked: int = 0
    skipped_metadata: int = 0
    skipped_different_content: int = 0
    errors: int = 0
    error_examples: list[str] | None = None


def _ordinary(path: Path, *, folder: bool = False) -> os.stat_result:
    info = path.lstat()
    flags = getattr(info, "st_file_attributes", 0)
    if (stat.S_ISLNK(info.st_mode)
            or flags & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
        raise AleappError("ALEAPP output includes a linked/reparse path")
    if folder and not stat.S_ISDIR(info.st_mode):
        raise AleappError("Expected an ALEAPP output directory")
    if not folder and not stat.S_ISREG(info.st_mode):
        raise AleappError("Expected an ordinary ALEAPP output file")
    return info


def _walk_files(root: Path):
    """Yield relative paths while rejecting links at every directory level."""
    pending = [root]
    while pending:
        current = pending.pop()
        _ordinary(current, folder=True)
        with os.scandir(current) as it:
            for entry in it:
                path = Path(entry.path)
                details = _ordinary(path, folder=entry.is_dir(follow_symlinks=False))
                if stat.S_ISDIR(details.st_mode):
                    pending.append(path)
                else:
                    yield path.relative_to(root), path, details


def _digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(1024 * 1024):
            h.update(block)
    return h.hexdigest()


def deduplicate_report(report_output: Path, *, apply: bool = False) -> DedupSummary:
    """Analyze or hard-link byte-identical finished ALEAPP staging aliases.

    Safety boundaries: expected run path, manifest with terminal analysis state,
    no link/reparse points, no modifications to original source, atomic replace
    of verified target with link to another *report* file only.
    """
    # Inspect the supplied path before resolve() so path aliases are rejected.
    original = Path(report_output).expanduser().absolute()
    _ordinary(original, folder=True)
    if not (original.name.startswith("ALEAPP_Output_")
            and original.parent.name == "aleapp-report"):
        raise AleappError("Must point to ALEAPP_Output_* directly inside a case aleapp-report")
    run = original.parent.parent
    _ordinary(original.parent, folder=True)
    _ordinary(run, folder=True)
    manifest_path = run / "manifest.json"
    _ordinary(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    status = manifest.get("analysis", {}).get("status")
    if status not in {"completed", "failed", "timed_out", "interrupted",
                      "output_limit_exceeded", "disk_space_low", "monitor_failed"}:
        raise AleappError("Refusing to change ALEAPP outputs without a terminal analysis status")
    left = original / "data" / "data"
    right = original / "data" / "user" / "0"
    for folder in (original / "data", original / "data" / "user", left, right):
        _ordinary(folder, folder=True)

    result = DedupSummary(mode="apply" if apply else "dry-run", error_examples=[])
    # Record per-path pre-link metadata because Windows creation-time metadata
    # may become shared by the two names after hardlinking. This log stays in
    # the local case; it is not exported as independently verified evidence.
    audit_log = run / "aleapp_alias_dedup_actions.jsonl"
    for relative, first, a_stat in _walk_files(left):
        second = right / relative
        if not second.exists():
            continue
        # Every path component of the counterpart must be a plain directory.
        node = right
        try:
            for part in relative.parts[:-1]:
                node = node / part
                _ordinary(node, folder=True)
            b_stat = _ordinary(second)
        except (OSError, AleappError):
            result.errors += 1
            continue
        result.matching_relative_paths += 1
        if (a_stat.st_dev, a_stat.st_ino) == (b_stat.st_dev, b_stat.st_ino):
            result.already_linked += 1
            continue
        # A hardlink necessarily shares metadata, so preserve independent
        # file timestamps/readonly flags by refusing mismatched metadata.
        if (a_stat.st_size != b_stat.st_size
                or a_stat.st_mtime_ns != b_stat.st_mtime_ns
                or stat.S_IMODE(a_stat.st_mode) != stat.S_IMODE(b_stat.st_mode)):
            result.skipped_metadata += 1
            continue
        try:
            if _digest(first) != _digest(second):
                result.skipped_different_content += 1
                continue
            result.eligible_verified_pairs += 1
            result.bytes_potentially_saved += b_stat.st_size
            if not apply:
                continue
            # File may change between scanning and replacement. Verify again.
            a_now, b_now = _ordinary(first), _ordinary(second)
            if ((a_now.st_size, a_now.st_mtime_ns, a_now.st_ino)
                    != (a_stat.st_size, a_stat.st_mtime_ns, a_stat.st_ino)
                    or (b_now.st_size, b_now.st_mtime_ns, b_now.st_ino)
                    != (b_stat.st_size, b_stat.st_mtime_ns, b_stat.st_ino)
                    or _digest(first) != _digest(second)):
                result.errors += 1
                continue
            temporary = second.parent / (".aurix-dedup-" + uuid.uuid4().hex)
            try:
                # Both inputs are report copies; never hardlink original source.
                os.link(first, temporary)
                entry = {
                    "recorded_utc": datetime.now(timezone.utc).isoformat(),
                    "phase": "prepared",
                    "source_report_path": first.relative_to(original).as_posix(),
                    "target_report_path": second.relative_to(original).as_posix(),
                    "verified_sha256": _digest(first),
                    "bytes": b_stat.st_size,
                    "previous_source_ctime_ns": a_stat.st_ctime_ns,
                    "previous_target_ctime_ns": b_stat.st_ctime_ns,
                    "previous_source_birthtime_ns": getattr(a_stat, "st_birthtime_ns", None),
                    "previous_target_birthtime_ns": getattr(b_stat, "st_birthtime_ns", None),
                    "previous_source_mtime_ns": a_stat.st_mtime_ns,
                    "previous_target_mtime_ns": b_stat.st_mtime_ns,
                }
                with audit_log.open("a", encoding="utf-8") as audit:
                    audit.write(json.dumps(entry, sort_keys=True) + "\n")
                    audit.flush()
                    os.fsync(audit.fileno())
                os.replace(temporary, second)
                with audit_log.open("a", encoding="utf-8") as audit:
                    audit.write(json.dumps({
                        "phase": "committed",
                        "target_report_path": second.relative_to(original).as_posix(),
                        "recorded_utc": datetime.now(timezone.utc).isoformat(),
                    }, sort_keys=True) + "\n")
                    audit.flush()
                    os.fsync(audit.fileno())
            finally:
                temporary.unlink(missing_ok=True)
            result.pairs_hardlinked += 1
            result.bytes_saved += b_stat.st_size
        except OSError as exc:
            result.errors += 1
            if len(result.error_examples) < 5:
                result.error_examples.append(type(exc).__name__)
            continue
    path = run / ("aleapp_alias_dedup_applied.json" if apply else "aleapp_alias_dedup_preview.json")
    payload = {
        **asdict(result),
        "analysis_status_before_operation": status,
        "output_directory": original.name,
        "scope": "generated_ALEAPP_data_data_and_data_user_0_only",
        "note": ("Full SHA-256 verification on every eligible pair. Physical savings "
                 "depend on NTFS/storage allocation. Hardlinks share future writes, "
                 "creation-time metadata and inode attributes. Per-path previous "
                 "creation times are logged before replacement in the actions journal. "
                 "Original source and ALEAPP parser result status unchanged."),
    }
    _write_json_atomic(path, payload)
    return result
