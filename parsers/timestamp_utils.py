"""Timestamp parsing without guessed timezone or epoch units.

AURIX never assigns UTC to timezone-naive values. Unix numeric timestamps are
not inferred because ALEAPP exports do not use a single timestamp unit.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Optional

_DATE_ONLY = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TZ_SUFFIX = re.compile(r"(?:[Zz]|[+-]\d{2}:?\d{2})$")
_PURE_NUMERIC = re.compile(r"^[+-]?\d+(?:\.\d+)?$")


@dataclass(frozen=True)
class TimestampResult:
    utc: Optional[str]
    local: Optional[str]
    status: str
    precision: Optional[str]


def parse_timestamp(value: Optional[str]) -> TimestampResult:
    if value is None or not str(value).strip():
        return TimestampResult(None, None, "missing", None)
    raw = str(value).strip()
    if raw.casefold() in {"unknown", "n/a", "not available", "null", "none"}:
        return TimestampResult(None, raw, "missing", None)
    if _DATE_ONLY.fullmatch(raw):
        try:
            datetime.strptime(raw, "%Y-%m-%d")
        except ValueError:
            return TimestampResult(None, None, "invalid", None)
        return TimestampResult(None, raw, "date_only", "day")
    if _PURE_NUMERIC.fullmatch(raw):
        return TimestampResult(None, raw, "numeric_unit_unknown", None)
    # ISO-like formats only, to prevent locale-dependent DD/MM/YYYY assumptions.
    candidate = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
    if not re.match(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}", candidate):
        return TimestampResult(None, raw, "unrecognized_format", None)
    if re.search(r"[+-]\d{4}$", candidate):
        candidate = candidate[:-5] + candidate[-5:-2] + ":" + candidate[-2:]
    try:
        dt = datetime.fromisoformat(candidate)
    except ValueError:
        return TimestampResult(None, raw, "invalid", None)
    precision = "microsecond" if "." in raw else ("second" if re.search(r":\d{2}(?:[.Zz+-]|$)", raw[16:]) else "minute")
    if dt.tzinfo is None or dt.utcoffset() is None:
        return TimestampResult(None, dt.isoformat(), "unknown_timezone", precision)
    utc = dt.astimezone(timezone.utc).isoformat(timespec="microseconds" if precision == "microsecond" else "seconds").replace("+00:00", "Z")
    return TimestampResult(utc, dt.isoformat(), "parsed_utc", precision)
