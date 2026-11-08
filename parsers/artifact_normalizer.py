"""Normalize one original ALEAPP TSV row without modifying evidence."""

import hashlib
import json
from pathlib import Path
from typing import Dict, Optional

from .forensic_record import ForensicRecord, SCHEMA_VERSION
from .mapping_registry import Mapping, SOURCE_ARTIFACT_HINT_FIELDS
from .timestamp_utils import parse_timestamp


def _first_nonempty(row: Dict[str, str], fields) -> tuple:
    for field in fields:
        if field in row and row[field] is not None and str(row[field]).strip():
            return field, row[field]
    return None, None


def _event_kind(mapping: Mapping, row: Dict[str, str]) -> str:
    if mapping.category == "sms" and mapping.event_type == "sms_message":
        t = row.get("Type", "").strip().casefold()
        if t in ("received", "incoming", "inbox"):
            return "sms_received"
        if t in ("sent", "outgoing"):
            return "sms_sent"
    return mapping.event_type


# Only a trusted, explicitly named timestamp field may turn media metadata
# into an index/record-creation event. A "Date Taken" or an unknown timestamp
# by itself must NOT be treated as user activity or an index insertion.
MEDIA_METADATA_EVENT_TIMESTAMPS = {
    "media_indexed": "Date Added",
    "download_indexed": "Date Added",
    "chat_media_record_created": "Creation Timestamp",
    "snap_media_record_created": "Create Time",
    "snapchat_message_record_created": "Creation Timestamp",
}


def normalize_row(*, case_id: str, run_id: str, source_export: str,
                  source_sha256: str, source_row: int, row: Dict[str, str],
                  mapping: Mapping, parser_version: Optional[str] = None) -> ForensicRecord:
    ts_field, ts_value = _first_nonempty(row, mapping.timestamp_fields)
    ts = parse_timestamp(ts_value)
    _, actor = _first_nonempty(row, mapping.actor_fields)
    _, target = _first_nonempty(row, mapping.target_fields)
    _, source_record_id = _first_nonempty(row, mapping.id_fields)
    _, artifact_hint = _first_nonempty(row, SOURCE_ARTIFACT_HINT_FIELDS)
    fingerprint = json.dumps(
        [SCHEMA_VERSION, case_id, run_id, source_export, source_sha256, source_row],
        ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    record_id = hashlib.sha256(fingerprint).hexdigest()

    # A source path printed by ALEAPP is a hint, NOT a verified Android file.
    # Preserve records even if their timestamp lacks a trusted semantic meaning;
    # those rows remain observations rather than timeline events.
    record_type = mapping.record_type
    required_field = MEDIA_METADATA_EVENT_TIMESTAMPS.get(mapping.event_type)
    if required_field is not None and (ts_field != required_field or ts.status != "parsed_utc"):
        record_type = "observation"
    # ALEAPP Wire rows can carry the Unix epoch as a sentinel instead of a
    # meaningful sent timestamp. Preserve the row, do not stage an event.
    if (source_export.casefold() == "wire messages.tsv" and ts.utc is not None
            and ts.utc.startswith("1970-01-01T00:00:00")):
        record_type = "observation"
    attrs = {key: row[key] for key in mapping.attribute_fields if key in row}
    return ForensicRecord(
        schema_version=SCHEMA_VERSION, record_id=record_id,
        case_id=case_id, run_id=run_id, category=mapping.category,
        event_type=_event_kind(mapping, row), record_type=record_type,
        mapping=mapping.name, timestamp_raw=ts_value, timestamp_field=ts_field,
        timestamp_utc=ts.utc, timestamp_local=ts.local,
        timestamp_status=ts.status, timestamp_precision=ts.precision,
        actor=actor, target=target, source_record_id=source_record_id,
        source_export=source_export, source_row=source_row,
        source_export_sha256=source_sha256, source_artifact_hint=artifact_hint,
        source_artifact_verified=False,
        parser_tool="ALEAPP", parser_version=parser_version,
        attributes=attrs, raw_data=row.copy(),
    )
