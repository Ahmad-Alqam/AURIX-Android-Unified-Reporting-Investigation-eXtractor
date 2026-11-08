"""Build a provenance-linked forensic timeline with exact-source duplicate suppression.

Keep all normalized source records. Only suppress proven equivalent event
representations in the derived timeline; never infer user intent.
"""
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import shutil
from typing import Any, Dict, Optional

from .event_eligibility import evaluate, parse_utc

SCHEMA_VERSION = "1.0"


class TimelineError(RuntimeError):
    pass


def jsonline(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def read_json(path: Path) -> dict:
    try:
        with path.open("r", encoding="utf-8") as stream:
            result = json.load(stream)
        if not isinstance(result, dict):
            raise TimelineError(f"Expected JSON object: {path.name}")
        return result
    except (OSError, UnicodeError, ValueError) as exc:
        raise TimelineError(f"Cannot read JSON: {path}") from exc


def sha256_file(path: Path) -> str:
    sha = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(1024 * 1024):
            sha.update(chunk)
    return sha.hexdigest()


def nested(path: Path, ancestor: Path) -> bool:
    return path == ancestor or ancestor in path.parents


def readonly_db(path: Path) -> sqlite3.Connection:
    # Path.as_uri() handles Windows drive letters and URL-escapes spaces.
    con = sqlite3.connect(path.resolve(strict=True).as_uri() + "?mode=ro", uri=True)
    con.execute("PRAGMA query_only=ON")
    return con


def validate_input(root: Path) -> tuple:
    if not root.is_dir():
        raise TimelineError("Normalized input directory not found")
    db_path = root / "forensic_records.db"
    jsonl_path = root / "forensic_records.jsonl"
    summary_path = root / "normalization_summary.json"
    prov_path = root / "provenance_manifest.json"
    for name in (db_path, jsonl_path, summary_path, prov_path):
        if not name.is_file() or name.is_symlink():
            raise TimelineError(f"Missing, invalid or symlink input: {name.name}")
    summary = read_json(summary_path)
    provenance = read_json(prov_path)
    expected = summary.get("forensic_records_jsonl_sha256")
    if not isinstance(expected, str) or len(expected) != 64 or provenance.get("forensic_records_jsonl_sha256") != expected:
        raise TimelineError("Normalization SHA-256 metadata missing or inconsistent")
    current = sha256_file(jsonl_path)
    if current != expected:
        raise TimelineError("Normalized JSONL hash mismatch: source changed or is corrupted")
    for key in ("case_id", "run_id"):
        if not summary.get(key) or summary.get(key) != provenance.get(key):
            raise TimelineError(f"Invalid or inconsistent {key}")
    return db_path, jsonl_path, summary_path, prov_path, summary, expected


def _sms_cross_export_key(record: dict):
    """Exact cross-export SMS identity; never infer equivalence from time alone.

    Both ALEAPP exports must identify a particular SMS row from the same
    source table. Repeated messages within one export are never suppressed.
    """
    if record.get("category") != "sms":
        return None
    export = str(record.get("source_export", "")).casefold()
    if export not in ("sms messages.tsv", "sms and mms messages.tsv"):
        return None
    raw = record.get("raw_data")
    if not isinstance(raw, dict):
        return None
    if export == "sms and mms messages.tsv":
        if str(raw.get("Source Table") or "").strip().casefold() != "sms":
            return None
        if str(raw.get("Message Type") or "").strip().casefold() != "sms":
            return None
    msgid = str(raw.get("MSG ID") or "").strip()
    address = str(raw.get("Address") or "").strip()
    direction = str(raw.get("Direction") or raw.get("Type") or "").strip().casefold()
    body = raw.get("Body")
    timestamp = record.get("timestamp_utc")
    if not msgid or not address or not direction or body is None or not timestamp:
        return None
    return (msgid, address, direction, str(body), timestamp,
            str(raw.get("Date Sent") or "").strip())


def event_context(category: str) -> str:
    """Explain what a source observation represents, not who performed it."""
    if category == "root_access":
        return "root_access_system_log"
    if category == "automation":
        return "automated_service_log"
    if category == "calendar":
        return "scheduled_event_not_execution"
    return "application_or_device_record"


def _check_index(con: sqlite3.Connection, expected_count: int):
    if con.execute("PRAGMA quick_check").fetchone()[0] != "ok":
        raise TimelineError("Normalized SQLite integrity check failed")
    count = con.execute("SELECT COUNT(*) FROM forensic_records").fetchone()[0]
    if count != expected_count:
        raise TimelineError(f"Normalized SQLite count mismatch: {count} vs {expected_count}")


def build_timeline(*, input_dir: Path, output: Path, from_utc: Optional[str] = None,
                   to_utc: Optional[str] = None) -> Dict[str, Any]:
    source = Path(input_dir).expanduser().resolve(strict=True)
    dest = Path(output).expanduser().resolve(strict=False)
    if dest.exists():
        raise TimelineError(f"Output already exists. Choose a new directory: {dest}")
    if not dest.parent.is_dir():
        raise TimelineError(f"Create output parent directory first: {dest.parent}")
    if nested(dest, source) or nested(source, dest):
        raise TimelineError("Output must not be inside normalized input or contain it")
    if (source.parent / "aleapp-report").exists() and nested(dest, source.parent / "aleapp-report"):
        raise TimelineError("Do not write inside the ALEAPP source report")
    start = parse_utc(from_utc) if from_utc else None
    end = parse_utc(to_utc) if to_utc else None
    if start and end and end <= start:
        raise TimelineError("--to-utc must be later than --from-utc (end is exclusive)")
    db_path, jsonl_path, summary_path, prov_path, normalization, input_hash = validate_input(source)
    input_count = normalization.get("records_normalized")
    if type(input_count) is not int or input_count < 0:
        raise TimelineError("Invalid normalized-record count in summary")

    included = []
    excluded = Counter()
    excluded_by_category = Counter()
    excluded_by_export = Counter()
    seen_by_export = Counter()
    timestamps_by_status = Counter()
    scanned = 0
    # Validate *every* SQLite index entry against the hashed JSONL, including
    # entries in non-events. Otherwise a modified index could hide valid events
    # by labeling them observations and bypass the selected-only index check.
    with closing(readonly_db(db_path)) as con:
        _check_index(con, input_count)
        query = ("SELECT record_id,case_id,run_id,category,event_type,record_type,"
                 "timestamp_utc,timestamp_status,source_export,source_row,jsonl_byte_offset "
                 "FROM forensic_records ORDER BY jsonl_byte_offset")
        with jsonl_path.open("rb") as original:
            for row in con.execute(query):
                (rec_id, case_id, run_id, category, event_type, rec_type, timestamp, time_status,
                 export, source_row, offset) = row
                scanned += 1
                seen_by_export[export] += 1
                timestamps_by_status[time_status] += 1
                if scanned % 100000 == 0:
                    print(f"Inspected {scanned:,}/{input_count:,} indexed records", flush=True)
                if type(offset) is not int or offset < 0:
                    raise TimelineError("Invalid normalized JSONL offset")
                original.seek(offset)
                try:
                    full = json.loads(original.readline().decode("utf-8"))
                except (UnicodeError, ValueError) as exc:
                    raise TimelineError("Invalid JSONL record at indexed offset") from exc
                indexed = {"record_id": rec_id, "case_id": case_id, "run_id": run_id,
                           "category": category, "event_type": event_type,
                           "record_type": rec_type, "timestamp_utc": timestamp,
                           "timestamp_status": time_status, "source_export": export,
                           "source_row": source_row}
                if not isinstance(full, dict) or any(full.get(k) != v for k, v in indexed.items()):
                    raise TimelineError("Index/JSONL mismatch at record " + str(rec_id))

                # Semantic approval is always performed on the full, verified
                # normalized record, not just untrusted index columns.
                if rec_type != "event":
                    reason = "not_event"
                elif time_status != "parsed_utc" or not timestamp:
                    reason = "timestamp_unavailable_or_uncertain"
                elif full.get("mapping") != "explicit":
                    reason = "not_explicitly_mapped"
                else:
                    reason, rule, dt = evaluate(full, full.get("timestamp_field"))
                    if reason == "included" and ((start and dt < start) or (end and dt >= end)):
                        reason = "outside_requested_interval"
                    if reason == "included":
                        if not isinstance(full.get("source_export_sha256"), str) or len(full["source_export_sha256"]) != 64:
                            raise TimelineError("Missing source-export hash")
                        included.append((dt, str(rec_id), offset, full, rule))
                        continue
                excluded[reason] += 1
                excluded_by_category[category] += 1
                excluded_by_export[(export, reason)] += 1
    if scanned != input_count:
        raise TimelineError("Input index scan count mismatch")
    included.sort(key=lambda r: (r[0],r[1]))
    # Suppress exact repeated Discord cache rows, retaining differing payloads.
    # Deduplicate cross-export SMS representations only when both *independent*
    # exports agree on stable message ID, body, direction, source and timestamp.
    # Normalized records, including suppressed timeline source rows, are kept.
    seen_discord_messages = set()
    discord_identity_payloads = {}
    duplicate_suppression = Counter()
    duplicate_source_links = []
    unique_events = []
    for item in included:
        dt, rec_id, offset, rec, rule = item
        if rec.get("category") == "discord" and rec.get("event_type") == "discord_cached_message":
            raw = rec.get("raw_data")
            if isinstance(raw, dict):
                message_id = str(raw.get("Message ID") or "").strip()
                channel_id = str(raw.get("Channel ID") or "").strip()
                if message_id and channel_id:
                    identity = (channel_id, message_id, rec["timestamp_utc"])
                    payload = {k: v for k, v in raw.items() if k not in
                               ("Source File", "Source DB Path", "Source Path")}
                    fingerprint = hashlib.sha256(json.dumps(payload, sort_keys=True,
                                                ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
                    key = identity + (fingerprint,)
                    existing = discord_identity_payloads.setdefault(identity, set())
                    if existing and fingerprint not in existing:
                        duplicate_suppression["discord_conflicting_payload_variants_preserved"] += 1
                    existing.add(fingerprint)
                    if key in seen_discord_messages:
                        excluded["duplicate_discord_cached_message"] += 1
                        excluded_by_category["discord"] += 1
                        excluded_by_export[(rec["source_export"], "duplicate_discord_cached_message")] += 1
                        duplicate_suppression["discord_exact_duplicates_suppressed"] += 1
                        duplicate_source_links.append({
                            "record_id": rec_id, "source_export": rec["source_export"],
                            "source_row": rec["source_row"],
                            "reason": "duplicate_discord_cached_message"})
                        continue
                    seen_discord_messages.add(key)
        unique_events.append(item)

    # Require exactly one representation from EACH SMS export for a key.
    # Ambiguous collisions within either export are preserved untouched.
    sms_groups = {}
    for item in unique_events:
        rec = item[3]
        key = _sms_cross_export_key(rec)
        if key is not None:
            sms_groups.setdefault(key, {}).setdefault(rec["source_export"].casefold(), []).append(item)
    sms_suppressed_ids = set()
    for grouped in sms_groups.values():
        compact = grouped.get("sms messages.tsv", [])
        combined = grouped.get("sms and mms messages.tsv", [])
        if len(compact) == 1 and len(combined) == 1:
            dropped = compact[0][3]
            kept = combined[0][3]
            sms_suppressed_ids.add(dropped["record_id"])
            duplicate_source_links.append({
                "record_id": dropped["record_id"],
                "source_export": dropped["source_export"],
                "source_row": dropped["source_row"],
                "canonical_record_id": kept["record_id"],
                "reason": "duplicate_sms_cross_export"})
            excluded["duplicate_sms_cross_export"] += 1
            excluded_by_category["sms"] += 1
            excluded_by_export[(dropped["source_export"], "duplicate_sms_cross_export")] += 1
            duplicate_suppression["sms_exact_cross_export_duplicates_suppressed"] += 1
    included = [item for item in unique_events if item[3]["record_id"] not in sms_suppressed_ids]

    event_semantics = Counter(rule.meaning for _, _, _, _, rule in included)
    event_contexts = Counter(event_context(rec["category"]) for _, _, _, rec, _ in included)
    overlap_candidates = sum(1 for _, _, _, _, rule in included if rule.possible_overlap)
    staging = Path(tempfile.mkdtemp(prefix=".aurix-timeline-", dir=str(dest.parent)))
    try:
        timeline_path = staging / "timeline_events.jsonl"
        timeline_db_path = staging / "timeline.db"
        categories = Counter(); event_types = Counter()
        with closing(sqlite3.connect(str(timeline_db_path))) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("""CREATE TABLE timeline_events(
                record_id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                timestamp_sort_utc TEXT NOT NULL,
                category TEXT NOT NULL,
                event_type TEXT NOT NULL,
                source_export TEXT NOT NULL,
                source_row INTEGER NOT NULL,
                timeline_jsonl_offset INTEGER NOT NULL,
                normalized_jsonl_offset INTEGER NOT NULL
            )""")
            with timeline_path.open("wb") as stream:
                for dt, rec_id, offset, rec, rule in included:
                    event = {
                        "timeline_schema_version": SCHEMA_VERSION,
                        "case_id": rec["case_id"], "run_id": rec["run_id"],
                        "record_id": rec_id,
                        "category": rec["category"], "event_type": rec["event_type"],
                        "timestamp_utc": rec["timestamp_utc"],
                        "timestamp_raw": rec.get("timestamp_raw"),
                        "timestamp_field": rec.get("timestamp_field"),
                        "timestamp_precision": rec.get("timestamp_precision"),
                        "time_meaning": rule.meaning,
                        "event_context": event_context(rec["category"]),
                        "source_export": rec["source_export"], "source_row": rec["source_row"],
                        "source_export_sha256": rec["source_export_sha256"],
                        "normalized_jsonl_byte_offset": offset,
                        "possible_cross_export_overlap": rule.possible_overlap,
                        "relationship_inferred": False,
                    }
                    pos = stream.tell()
                    stream.write(jsonline(event))
                    # Fixed six-digit fractions for correct SQLite chronological ordering.
                    canonical_sort_time = dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
                    db.execute("INSERT INTO timeline_events VALUES(?,?,?,?,?,?,?,?,?)", (
                        rec_id,rec["timestamp_utc"],canonical_sort_time,
                        rec["category"],rec["event_type"],
                        rec["source_export"],rec["source_row"],pos,offset))
                    categories[rec["category"]] += 1
                    event_types[rec["event_type"]] += 1
            db.execute("CREATE INDEX idx_timeline_time ON timeline_events(timestamp_sort_utc,record_id)")
            db.execute("CREATE INDEX idx_timeline_category_time ON timeline_events(category,timestamp_sort_utc,record_id)")
            db.commit()
            if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise TimelineError("Timeline database integrity check failed")
            if db.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0] != len(included):
                raise TimelineError("Timeline record count mismatch")
        output_hash = sha256_file(timeline_path)
        # Quality figures are *annotations*, not inferred counts of user
        # actions. Count all normalized records and explain why they were
        # excluded, including timezone uncertainty and potential overlap.
        quality = {
            "input_records": scanned,
            "records_in_timeline": len(included),
            "records_excluded": scanned - len(included),
            "all_index_rows_checked_against_hashed_jsonl": True,
            "timestamp_status_of_all_normalized_rows": dict(sorted(timestamps_by_status.items())),
            "source_record_counts": dict(sorted(seen_by_export.items())),
            "excluded_by_source_and_reason": [
                {"source_export": export, "reason": reason, "count": count}
                for (export, reason), count in sorted(excluded_by_export.items())
            ],
            "timeline_event_time_semantics": dict(sorted(event_semantics.items())),
            "timeline_event_contexts": dict(sorted(event_contexts.items())),
            "possible_cross_export_overlap_events_not_suppressed": overlap_candidates,
            "duplicate_suppression": dict(sorted(duplicate_suppression.items())),
            "suppressed_exact_duplicate_source_references": duplicate_source_links,
            "interpretation_warnings": [
                "Timeline entries are database/log observations, not necessarily unique human actions.",
                "Timezone-naive values remain outside the UTC timeline; no offset is guessed.",
                "Only verified equivalent Discord cache rows and paired cross-export SMS records are suppressed from the timeline; original evidence is retained.",
                "Potential browser or other cross-export overlaps are not suppressed without a reliable equivalence key.",
                "No external application storage or ALEAPP plugin failures are repaired by timeline generation."
            ],
        }
        with (staging/"timeline_quality_report.json").open("w",encoding="utf-8") as f:
            json.dump(quality,f,indent=2,ensure_ascii=False);f.write("\n")
        common = {"timeline_schema_version": SCHEMA_VERSION,
                  "case_id": normalization["case_id"],"run_id": normalization["run_id"],
                  "input_normalization_jsonl_sha256":input_hash,
                  "timeline_events_jsonl_sha256":output_hash,
                  "timeline_events":len(included), "records_seen":scanned,
                  "exclusion_reasons": dict(sorted(excluded.items())),
                  "by_category":dict(sorted(categories.items())),
                  "by_event_context":dict(sorted(event_contexts.items())),
                  "by_event_type":dict(sorted(event_types.items())),
                  "utc_from_inclusive":from_utc, "utc_to_exclusive":to_utc,
                  "earliest_event_utc":included[0][3]["timestamp_utc"] if included else None,
                  "latest_event_utc":included[-1][3]["timestamp_utc"] if included else None,
                  "policy":"Strict explicit event allowlist; no AI/correlation. Suppress exact duplicate Discord cache observations and proven matched cross-export SMS rows; preserve conflicts and all original normalized rows.",
                  "quality_report":"timeline_quality_report.json",
                  "source_files_unmodified":True}
        with (staging/"timeline_summary.json").open("w",encoding="utf-8") as f:
            json.dump(common,f,indent=2,ensure_ascii=False);f.write("\n")
        with (staging/"excluded_records_summary.json").open("w",encoding="utf-8") as f:
            json.dump({"records_not_in_timeline":scanned-len(included),
                       "reasons":dict(sorted(excluded.items())),
                       "excluded_by_category":dict(sorted(excluded_by_category.items())),
                       "notes":"All excluded evidence remains in the unmodified normalized dataset. No record was deleted."},
                      f,indent=2,ensure_ascii=False);f.write("\n")
        with (staging/"timeline_validation.json").open("w",encoding="utf-8") as f:
            json.dump({"index_integrity":"ok", "normalized_jsonl_sha256_verified": True,
                       "event_count_matches_sqlite":True,
                       "event_order":"UTC ascending; tie-break record_id",
                       "all_selected_records_checked_against_jsonl":True,
                       "all_index_records_checked_against_jsonl":True,
                       "total_record_count_accounted_for":scanned == len(included)+sum(excluded.values()),
                       "source_manifest_sha256":normalization.get("manifest_sha256")},
                      f,indent=2);f.write("\n")
        with (staging/"timeline_provenance.json").open("w",encoding="utf-8") as f:
            json.dump({"case_id":normalization["case_id"],"run_id":normalization["run_id"],
                       "normalized_directory":str(source),
                       "normalized_jsonl_sha256":input_hash,
                       "timeline_jsonl_sha256":output_hash,
                       "normalized_sqlite_sha256":sha256_file(db_path),
                       "normalization_summary_sha256":sha256_file(summary_path),
                       "normalized_provenance_sha256":sha256_file(prov_path),
                       "linkage":"Each event has normalized record_id and its JSONL byte offset; original ALEAPP TSV sources are NOT reverified by timeline stage.",
                       "source_verified_level":"normalized JSONL and index; upstream export hashes are inherited, not independently rechecked"},
                      f,indent=2);f.write("\n")
        staging.rename(dest)
        return common
    finally:
        if staging.exists():
            shutil.rmtree(staging)
