"""Versioned output schema for normalized ALEAPP rows (no external dependencies)."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Optional

SCHEMA_VERSION = "1.0"


@dataclass
class ForensicRecord:
    schema_version: str
    record_id: str
    case_id: str
    run_id: str
    category: str
    event_type: str
    record_type: str
    mapping: str
    timestamp_raw: Optional[str]
    timestamp_field: Optional[str]
    timestamp_utc: Optional[str]
    timestamp_local: Optional[str]
    timestamp_status: str
    timestamp_precision: Optional[str]
    actor: Optional[str]
    target: Optional[str]
    source_record_id: Optional[str]
    source_export: str
    source_row: int
    source_export_sha256: str
    source_artifact_hint: Optional[str]
    source_artifact_verified: bool
    parser_tool: str
    parser_version: Optional[str]
    attributes: Dict[str, Any] = field(default_factory=dict)
    raw_data: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)
