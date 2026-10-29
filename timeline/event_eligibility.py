"""Eligibility is semantic, not mere timestamp proximity."""
from datetime import datetime, timezone
import re
from typing import Mapping, Optional, Tuple
from .event_registry import EventRule, event_rule


UTC_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")


def parse_utc(value: str) -> datetime:
    if not isinstance(value, str) or not UTC_PATTERN.fullmatch(value):
        raise ValueError("Expected explicit ISO 8601 UTC timestamp with Z suffix")
    result = datetime.fromisoformat(value[:-1] + "+00:00")
    if result.utcoffset() != timezone.utc.utcoffset(result):
        raise ValueError("UTC offset was not zero")
    return result


def evaluate(row: Mapping[str, object], timestamp_field: Optional[str]) -> Tuple[str, Optional[EventRule], Optional[datetime]]:
    if row.get("record_type") != "event":
        return "not_event", None, None
    if row.get("timestamp_status") != "parsed_utc" or not row.get("timestamp_utc"):
        return "timestamp_unavailable_or_uncertain", None, None
    if row.get("category") == "other" or row.get("event_type") in ("artifact_observation", "app_usage_event"):
        return "not_semantically_approved", None, None
    rule = event_rule(str(row.get("category")), str(row.get("event_type")), str(row.get("source_export")), timestamp_field)
    if not rule:
        return "not_semantically_approved", None, None
    try:
        dt = parse_utc(str(row.get("timestamp_utc")))
    except (ValueError, OverflowError):
        return "invalid_utc_timestamp", None, None
    return "included", rule, dt
