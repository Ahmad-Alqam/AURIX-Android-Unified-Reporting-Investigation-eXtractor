"""Repeatable, offline ALEAPP -> AURIX JSONL/SQLite normalization pipeline.

Always writes into a NEW directory; original ALEAPP output is read-only.
Does not infer original Android-file hashes from TSV rows.
"""

from collections import Counter
from contextlib import closing
import csv
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any, Dict, Optional

from .aleapp_tsv_reader import TsvInputError, export_files, iter_tsv_rows, locate_exports, sha256_file
from .artifact_normalizer import normalize_row
from .mapping_registry import mapping_for
from .forensic_record import SCHEMA_VERSION


class NormalizationError(RuntimeError):
    pass


def _json_line(data: Dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), sort_keys=True) + "\n"


def _is_within(path: Path, ancestor: Path) -> bool:
    return path == ancestor or ancestor in path.parents


def _load_manifest(path: Optional[Path]) -> Dict[str, Any]:
    if path is None:
        raise NormalizationError("--manifest is required for case and parser provenance")
    if not path.is_file():
        raise NormalizationError(f"Manifest not found: {path}")
    try:
        with path.open("r", encoding="utf-8") as f:
            manifest = json.load(f)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise NormalizationError("Manifest is not valid UTF-8 JSON") from exc
    if not isinstance(manifest, dict):
        raise NormalizationError("Manifest must be a JSON object")
    if not isinstance(manifest.get("case_id"), str) or not manifest["case_id"].strip():
        raise NormalizationError("Manifest missing case_id")
    if not isinstance(manifest.get("run_id"), str) or not manifest["run_id"].strip():
        raise NormalizationError("Manifest missing run_id")
    return manifest


def _init_db(path: Path) -> sqlite3.Connection:
    """SQLite indexes records; canonical full payloads remain in sibling JSONL.

    Avoids needlessly storing raw forensic message bodies twice, which can
    produce gigabytes of redundant data for large ALEAPP exports.
    """
    con = sqlite3.connect(str(path))
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("""
        CREATE TABLE forensic_records (
            record_id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL,
            run_id TEXT NOT NULL,
            category TEXT NOT NULL,
            event_type TEXT NOT NULL,
            record_type TEXT NOT NULL,
            timestamp_utc TEXT,
            timestamp_status TEXT NOT NULL,
            actor TEXT,
            target TEXT,
            source_export TEXT NOT NULL,
            source_row INTEGER NOT NULL,
            jsonl_byte_offset INTEGER NOT NULL
        )
    """)
    return con


def load_record_from_index(db_path: Path, record_id: str) -> Dict[str, Any]:
    """Resolve an indexed record to its complete, original JSONL representation."""
    db_path = Path(db_path)
    # sqlite3.Connection context manager commits/rolls back but does NOT close.
    # closing() is necessary on Windows so the DB is not left file-locked.
    with closing(sqlite3.connect(str(db_path))) as con:
        result = con.execute(
            "SELECT jsonl_byte_offset FROM forensic_records WHERE record_id = ?", (record_id,)
        ).fetchone()
    if result is None:
        raise KeyError("No normalized record with requested ID")
    with (db_path.parent / "forensic_records.jsonl").open("rb") as f:
        f.seek(result[0])
        obj = json.loads(f.readline().decode("utf-8"))
    if obj.get("record_id") != record_id:
        raise NormalizationError("JSONL offset/record ID mismatch; output may be corrupt")
    return obj


def normalize_aleapp(*, aleapp_output: Path, manifest_path: Path, output: Path,
                     max_field_mb: int = 16, progress_every: int = 25,
                     write_sqlite: bool = True) -> Dict[str, Any]:
    exports = locate_exports(aleapp_output)
    manifest_path = Path(manifest_path).expanduser().resolve(strict=True)
    manifest = _load_manifest(manifest_path)
    root = exports.parent.resolve()
    out = Path(output).expanduser().resolve(strict=False)
    if _is_within(out, root) or _is_within(root, out):
        raise NormalizationError("Output must be outside the ALEAPP source/report folder")
    if _is_within(out, manifest_path):
        raise NormalizationError("Output cannot overwrite the acquisition manifest")
    if out.exists():
        raise NormalizationError(f"Output already exists; use a NEW output directory: {out}")
    if max_field_mb < 1:
        raise NormalizationError("max_field_mb must be positive")
    if not out.parent.exists():
        raise NormalizationError(f"Create the output parent folder first: {out.parent}")
    if not out.parent.is_dir():
        raise NormalizationError("Output parent is not a directory")
    files = list(export_files(exports))
    analysis = manifest.get("analysis") if isinstance(manifest.get("analysis"), dict) else {}
    parser_version = analysis.get("tool_version") if isinstance(analysis.get("tool_version"), str) else None
    manifest_sha = sha256_file(manifest_path)

    # Stage output in a fresh temporary sibling, then atomically publish.
    staging = Path(tempfile.mkdtemp(prefix=".aurix-normalizing-", dir=str(out.parent)))
    db = None
    publish = False
    batch = []
    summary: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "case_id": manifest["case_id"],
        "run_id": manifest["run_id"],
        "aleapp_status_from_manifest": analysis.get("status"),
        "aleapp_parser_version": parser_version,
        "input_export_directory": str(exports),
        "manifest_sha256": manifest_sha,
        "integrity_scope": "ALEAPP TSV exports SHA-256 before and after read; original Android source files NOT reverified",
        "total_exports": len(files),
        "exports_processed": 0,
        "rows_seen": 0,
        "records_normalized": 0,
        "rows_rejected": 0,
        "files_failed": 0,
        "by_category": {},
        "by_timestamp_status": {},
        "by_mapping": {},
        "per_export": [],
        "errors": [],
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    cat_counts, time_counts, mapping_counts = Counter(), Counter(), Counter()
    record_type_counts = Counter()
    try:
        jsonl_path = staging / "forensic_records.jsonl"
        errors_path = staging / "normalization_errors.jsonl"
        source_manifest_path = staging / "provenance_manifest.json"
        if write_sqlite:
            db = _init_db(staging / "forensic_records.db")
            db.execute("BEGIN")
        with jsonl_path.open("wb") as jsonl, \
             errors_path.open("w", encoding="utf-8", newline="\n") as errors:
            for idx, source in enumerate(files, start=1):
                mapping = mapping_for(source.name)
                source_rel = source.name
                input_hash = sha256_file(source)
                file_seen = file_ok = file_bad = 0
                file_times, file_record_types = Counter(), Counter()
                try:
                    for row_index, row, error in iter_tsv_rows(source, max_field_mb):
                        file_seen += 1
                        summary["rows_seen"] += 1
                        if error:
                            file_bad += 1
                            summary["rows_rejected"] += 1
                            errors.write(_json_line({"source_export": source_rel, "source_row": row_index, "error": error}))
                            continue
                        record = normalize_row(
                            case_id=manifest["case_id"], run_id=manifest["run_id"],
                            source_export=source_rel, source_sha256=input_hash,
                            source_row=row_index, row=row, mapping=mapping,
                            parser_version=parser_version,
                        )
                        obj = record.as_dict()
                        payload = _json_line(obj).encode("utf-8")
                        byte_offset = jsonl.tell()
                        jsonl.write(payload)
                        if db is not None:
                            batch.append((
                                record.record_id, record.case_id, record.run_id,
                                record.category, record.event_type, record.record_type,
                                record.timestamp_utc, record.timestamp_status,
                                record.actor, record.target,
                                record.source_export, record.source_row, byte_offset,
                            ))
                            if len(batch) >= 5000:
                                db.executemany(
                                    "INSERT INTO forensic_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", batch
                                )
                                batch.clear()
                                db.commit()
                                db.execute("BEGIN")
                        file_ok += 1
                        summary["records_normalized"] += 1
                        cat_counts[record.category] += 1
                        mapping_counts[record.mapping] += 1
                        time_counts[record.timestamp_status] += 1
                        record_type_counts[record.record_type] += 1
                        file_times[record.timestamp_status] += 1
                        file_record_types[record.record_type] += 1
                except (OSError, UnicodeError, ValueError, csv.Error) as exc:
                    # Fail the run rather than publish a partial, misleading dataset.
                    raise NormalizationError(f"Cannot completely read {source_rel}: {type(exc).__name__}") from exc
                output_hash = sha256_file(source)
                if output_hash != input_hash:
                    raise NormalizationError(f"Input export changed during normalization: {source_rel}")
                summary["exports_processed"] += 1
                summary["per_export"].append({
                    "export": source_rel,
                    "export_sha256": input_hash,
                    "mapping": mapping.name,
                    "category": mapping.category,
                    "rows_seen": file_seen,
                    "normalized": file_ok,
                    "rejected": file_bad,
                    "timestamp_statuses": dict(sorted(file_times.items())),
                    "record_types": dict(sorted(file_record_types.items())),
                })
                if progress_every and (idx % progress_every == 0 or idx == len(files)):
                    print(f"Normalized {idx}/{len(files)} exports; {summary['records_normalized']:,} rows", flush=True)
        if db is not None:
            if batch:
                db.executemany("INSERT INTO forensic_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", batch)
                batch.clear()
            db.commit()
            db.execute("CREATE INDEX idx_records_time ON forensic_records(timestamp_utc)")
            db.execute("CREATE INDEX idx_records_category_time ON forensic_records(category, timestamp_utc)")
            db.execute("CREATE INDEX idx_records_source ON forensic_records(source_export, source_row)")
            db.commit()
            check = db.execute("PRAGMA quick_check").fetchone()[0]
            if check != "ok":
                raise NormalizationError("SQLite quick_check failed")
            db.close()
            db = None
        summary["forensic_records_jsonl_sha256"] = sha256_file(jsonl_path)
        summary["sqlite_payload_model"] = "SQLite indexes JSONL byte offsets; keep SQLite and JSONL together" if write_sqlite else None
        summary["by_category"] = dict(sorted(cat_counts.items()))
        summary["by_timestamp_status"] = dict(sorted(time_counts.items()))
        summary["by_mapping"] = dict(sorted(mapping_counts.items()))
        summary["by_record_type"] = dict(sorted(record_type_counts.items()))
        # Report classification and timestamp coverage without identifying
        # person/account names or copying the raw forensic record payloads.
        quality = {
            "exports_processed": summary["exports_processed"],
            "records_normalized": summary["records_normalized"],
            "records_rejected": summary["rows_rejected"],
            "unmapped_exports": [
                {"source_export": row["export"], "rows": row["normalized"]}
                for row in summary["per_export"] if row["mapping"] == "generic"
            ],
            "family_mapped_exports": [
                {"source_export": row["export"], "rows": row["normalized"]}
                for row in summary["per_export"] if row["mapping"] == "family"
            ],
            "timestamp_status_totals": summary["by_timestamp_status"],
            "record_type_totals": summary["by_record_type"],
            "exports_with_uncertain_timezones": [
                {"source_export": row["export"],
                 "unknown_timezone_rows": row["timestamp_statuses"].get("unknown_timezone", 0)}
                for row in summary["per_export"]
                if row["timestamp_statuses"].get("unknown_timezone", 0) > 0
            ],
            "interpretation_warnings": [
                "An explicit observation mapping identifies an artifact, not an independently verified user action.",
                "Some ALEAPP timestamp columns lack explicit timezone; AURIX does not assume UTC.",
                "This report describes processed ALEAPP exports, not all private application data on the phone.",
                "Missing WhatsApp/Telegram/Instagram message exports cannot be restored by normalization."
            ],
        }
        with (staging / "normalization_quality_report.json").open("w", encoding="utf-8") as f:
            json.dump(quality, f, indent=2, ensure_ascii=False);f.write("\n")
        summary["quality_report"] = "normalization_quality_report.json"
        with (staging / "normalization_summary.json").open("w", encoding="utf-8") as f:
            json.dump(summary, f, indent=2, ensure_ascii=False)
            f.write("\n")
        with source_manifest_path.open("w", encoding="utf-8") as f:
            json.dump({
                "schema_version": SCHEMA_VERSION,
                "case_id": manifest["case_id"], "run_id": manifest["run_id"],
                "manifest_sha256": manifest_sha,
                "forensic_records_jsonl_sha256": summary["forensic_records_jsonl_sha256"],
                "aleapp_output": str(root),
                "provenance_scope": "tsv_export_hashes_only; source_artifact_hint fields are unverified",
                "exports": [{"name": r["export"], "sha256": r["export_sha256"]} for r in summary["per_export"]],
            }, f, indent=2, ensure_ascii=False)
            f.write("\n")
        # Detect if manifest was modified while the normalization ran.
        if sha256_file(manifest_path) != manifest_sha:
            raise NormalizationError("Acquisition manifest changed during normalization")
        if out.exists():
            raise NormalizationError("Output appeared during processing; refusing to replace it")
        staging.rename(out)
        publish = True
        return summary
    finally:
        if db is not None:
            db.close()
        if not publish:
            shutil.rmtree(staging)
