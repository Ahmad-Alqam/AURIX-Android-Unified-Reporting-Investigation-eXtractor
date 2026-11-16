"""Read-only native investigation quality and timestamp uncertainty audit.

An unknown timezone or an unclassified application is an evidence constraint,
not permission to invent an application, sender, or UTC timestamp.
"""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from .evidence_search import _open


def quality_audit(run: Path, top: int = 15) -> dict:
    if not 1 <= top <= 100:
        raise ValueError("top must be 1..100")
    with closing(_open(Path(run))) as db:
        total = db.execute("""SELECT COUNT(*) FROM artifacts
            WHERE source_type='normalized'""").fetchone()[0]
        status = dict(db.execute("""SELECT timestamp_status, COUNT(*)
            FROM artifacts WHERE source_type='normalized'
            GROUP BY timestamp_status"""))
        unknown_app = db.execute("""SELECT COUNT(*) FROM artifacts
            WHERE source_type='normalized'
              AND application IN ('Unknown source','Browser / Unspecified')""").fetchone()[0]
        missing_utc = db.execute("""SELECT COUNT(*) FROM artifacts
            WHERE source_type='normalized' AND timestamp_status='parsed_utc'
              AND (timestamp_utc IS NULL OR timestamp_utc='')""").fetchone()[0]
        uncertain_assigned = db.execute("""SELECT COUNT(*) FROM artifacts
            WHERE source_type='normalized' AND timestamp_status!='parsed_utc'
              AND timestamp_utc IS NOT NULL""").fetchone()[0]
        malformed = []
        # Defensive check of stored parsed UTC timestamps without inferring
        # timezone for uncertain values. This is a consistency audit only.
        for rid, value, name in db.execute("""SELECT record_id,timestamp_utc,source_export
            FROM artifacts WHERE source_type='normalized'
              AND timestamp_status='parsed_utc' AND timestamp_utc IS NOT NULL"""):
            try:
                parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
                if not value.endswith('Z') or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
                    raise ValueError('UTC timestamp without canonical Z suffix')
            except (ValueError, TypeError, OverflowError, AttributeError):
                if len(malformed) < top:
                    malformed.append({'record_id': rid, 'source_export': name,
                                      'timestamp_as_indexed': str(value)[:50]})
        def breakdown(where: str) -> list[dict]:
            sql = f"""SELECT source_export,COUNT(*) FROM artifacts
                WHERE source_type='normalized' AND ({where})
                GROUP BY source_export ORDER BY COUNT(*) DESC,source_export LIMIT ?"""
            return [{'source_export': export, 'records': number}
                    for export,number in db.execute(sql, (top,))]
        no_timezone = breakdown("timestamp_status='unknown_timezone'")
        no_timestamp = breakdown("timestamp_status='missing'")
        uncertain_other = breakdown("timestamp_status NOT IN ('parsed_utc', 'missing', 'unknown_timezone')")
        unidentified = breakdown("application IN ('Unknown source','Browser / Unspecified')")
        metadata = dict(db.execute("SELECT key,value FROM metadata"))
        return {
            'schema_version': metadata.get('schema_version'),
            'normalized_records': total,
            'timestamp_status': status,
            'parsed_utc_without_value': missing_utc,
            'non_utc_status_with_utc_value': uncertain_assigned,
            'invalid_utc_examples': malformed,
            'unknown_or_unspecified_application_records': unknown_app,
            'top_unknown_timezone_exports': no_timezone,
            'top_missing_timestamp_exports': no_timestamp,
            'top_other_uncertain_timestamp_exports': uncertain_other,
            'top_unattributed_application_exports': unidentified,
            'timestamp_index_consistent': not(missing_utc or uncertain_assigned or malformed),
            'source_timestamps_unmodified': True,
            'note': ('No application identity, UTC offset, or deleted/hidden record is inferred. '
                     'The original normalized JSONL, timeline, and acquisition manifest are unchanged.')
        }
