"""Standalone command: python -m timeline {build,query,verify}."""
import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys

from .timeline_builder import TimelineError, build_timeline, read_json, readonly_db, sha256_file
from .event_eligibility import parse_utc


def cli() -> int:
    parser = argparse.ArgumentParser(prog="python -m timeline", description="AURIX offline evidence-preserving raw timeline")
    cmds = parser.add_subparsers(dest="action", required=True)
    b = cmds.add_parser("build", help="Build a new timeline from a normalized directory")
    b.add_argument("--input", required=True, type=Path, help="Existing normalized directory")
    b.add_argument("--output", required=True, type=Path, help="NEW timeline output directory")
    b.add_argument("--from-utc", help="Inclusive ISO 8601 UTC start, e.g. 2022-08-16T00:00:00Z")
    b.add_argument("--to-utc", help="Exclusive ISO 8601 UTC end")
    q = cmds.add_parser("query", help="Print timeline event metadata (no message bodies)")
    q.add_argument("--input", required=True, type=Path, help="Timeline output directory")
    q.add_argument("--category", help="e.g. sms, call_history, whatsapp")
    q.add_argument("--from-utc", help="Inclusive start UTC")
    q.add_argument("--to-utc", help="Exclusive end UTC")
    q.add_argument("--limit", type=int, default=15)
    v = cmds.add_parser("verify", help="Check timeline hash, integrity, order and SQLite linkage")
    v.add_argument("--input", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.action == "build":
            summary = build_timeline(input_dir=args.input,output=args.output,
                                     from_utc=args.from_utc,to_utc=args.to_utc)
            print("Raw forensic timeline created successfully.")
            print(f"Normalized records inspected: {summary['records_seen']:,}")
            print(f"Timeline events: {summary['timeline_events']:,}")
            print(f"Retained outside timeline: {summary['records_seen']-summary['timeline_events']:,}")
            print(f"Category counts: {json.dumps(summary['by_category'], sort_keys=True)}")
            print(f"Exclusion reasons: {json.dumps(summary['exclusion_reasons'], sort_keys=True)}")
            print(f"Output: {args.output}")
            return 0
        if args.action == "query":
            if args.limit < 1 or args.limit > 500:
                raise TimelineError("--limit must be between 1 and 500")
            start = parse_utc(args.from_utc) if args.from_utc else None
            end = parse_utc(args.to_utc) if args.to_utc else None
            if start and end and end <= start:
                raise TimelineError("End must be later than start")
            file = args.input / "timeline_events.jsonl"
            if not file.is_file():
                raise TimelineError("timeline_events.jsonl not found")
            seen = 0
            with file.open("r",encoding="utf-8") as stream:
                for line in stream:
                    e = json.loads(line)
                    if args.category and e["category"] != args.category:
                        continue
                    ts = parse_utc(e["timestamp_utc"])
                    if (start and ts < start) or (end and ts >= end):
                        continue
                    print(f"{e['timestamp_utc']} | {e['category']:<14} | {e['event_type']:<22} | "
                          f"{e['source_export']} row {e['source_row']} | {e['record_id'][:12]}")
                    seen += 1
                    if seen >= args.limit:
                        break
            print(f"Displayed {seen} event(s); chronological proximity implies no relationship.")
            return 0
        if args.action == "verify":
            directory = args.input
            summary = read_json(directory/"timeline_summary.json")
            input_info = read_json(directory/"timeline_provenance.json")
            p = directory/"timeline_events.jsonl"
            if not p.is_file() or sha256_file(p) != summary.get("timeline_events_jsonl_sha256") or input_info.get("timeline_jsonl_sha256") != summary.get("timeline_events_jsonl_sha256"):
                raise TimelineError("Timeline JSONL hash mismatch")
            count = 0; last = None
            with closing(readonly_db(directory/"timeline.db")) as db, p.open("rb") as stream:
                if db.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise TimelineError("SQLite quick_check failed")
                for line in stream:
                    line_offset = stream.tell() - len(line)
                    try:
                        rec = json.loads(line)
                        stamp = parse_utc(rec["timestamp_utc"])
                        tie = (stamp,rec["record_id"])
                    except (ValueError, KeyError) as exc:
                        raise TimelineError("Malformed timeline JSONL record") from exc
                    if last is not None and tie < last:
                        raise TimelineError("Timeline order violated")
                    last = tie
                    row = db.execute("SELECT category,event_type,timestamp_utc,source_export,source_row,timeline_jsonl_offset,normalized_jsonl_offset,timestamp_sort_utc FROM timeline_events WHERE record_id=?",(rec["record_id"],)).fetchone()
                    expected = (rec["category"],rec["event_type"],rec["timestamp_utc"],
                                rec["source_export"],rec["source_row"],line_offset,
                                rec["normalized_jsonl_byte_offset"],stamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
                    if row != expected:
                        raise TimelineError("Timeline SQLite/JSONL mismatch")
                    count += 1
                if count != summary.get("timeline_events") or count != db.execute("SELECT COUNT(*) FROM timeline_events").fetchone()[0]:
                    raise TimelineError("Timeline event count mismatch")
            print(f"Verified: {count:,} ordered timeline events; SHA-256 and SQLite OK")
            return 0
        parser.error("Unexpected command")
    except (TimelineError, OSError, sqlite3.Error, json.JSONDecodeError, ValueError) as exc:
        print(f"AURIX timeline error: {exc}",file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(cli())
