"""Read-only timelines derived from the forensic index; originals are unchanged.

Original: exactly upstream AURIX timeline membership.
Investigator: focused semantic actions, excluding routine telemetry and caches.
Highlights: high-signal messages/calls/media/downloads without browser floods.
Comprehensive: all normalized records with parseable UTC timestamps.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from .evidence_index import InvestigationError
from .evidence_search import _open, _time_filter


def timeline_events(run:Path, *, view:str="investigator", application:str|None=None,
                    from_utc:str|None=None, to_utc:str|None=None, limit:int=50,
                    include_copies:bool=False, ascending:bool=True)->list[dict]:
    if view not in {"original","investigator","highlights","comprehensive"}:
        raise InvestigationError("Timeline view must be original, investigator, highlights or comprehensive")
    if not 1<=limit<=200:
        raise InvestigationError("Limit must be 1..200")
    predicate = {"original":"a.in_timeline=1", "investigator":"a.investigator_timeline=1",
                 "highlights":"a.investigator_timeline=1 AND a.timeline_priority='high'",
                 "comprehensive":"a.source_type='normalized' AND a.timestamp_status='parsed_utc'"}[view]
    conditions=[predicate,"a.timestamp_utc IS NOT NULL"]
    params=[]
    if application:
        conditions.append("a.application = ? COLLATE NOCASE")
        params.append(application)
    if from_utc:
        conditions.append("julianday(a.timestamp_utc) >= julianday(?)")
        params.append(_time_filter(from_utc))
    if to_utc:
        conditions.append("julianday(a.timestamp_utc) < julianday(?)")
        params.append(_time_filter(to_utc))
    if not include_copies:
        conditions.append("(a.event_key IS NULL OR a.record_id = (SELECT MIN(b.record_id) FROM artifacts b WHERE b.event_key=a.event_key))")
    order="ASC" if ascending else "DESC"
    sql=f"""SELECT a.record_id,a.application,a.category,a.event_type,a.timestamp_utc,
        a.source_export,a.source_row,a.preview,a.in_timeline,a.investigator_timeline,
        a.event_key,a.source_context,a.timeline_selection_reason,a.timeline_priority
        FROM artifacts a WHERE {' AND '.join(conditions)}
        ORDER BY a.timestamp_utc {order},a.record_id LIMIT ?"""
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        result=[dict(r) for r in con.execute(sql,(*params,limit))]
        for row in result:
            key=row.pop("event_key")
            if key:
                group=con.execute("SELECT COUNT(*) FROM artifacts WHERE event_key=?",(key,)).fetchone()[0]
            else:
                group=1
            row["source_observation_count"]=group
            row["duplicate_observations_collapsed"]=not include_copies and group>1
        return result


def timeline_audit(run:Path, top:int=15)->dict:
    with closing(_open(run)) as con:
        counts=dict(con.execute("SELECT key,value FROM metadata"))
        result={
            "source_timeline_unchanged":True,
            "normalized_records":int(counts.get("normalized_records",0)),
            "original_timeline_records":int(counts.get("timeline_records",0)),
            "investigator_timeline_observations":con.execute("SELECT COUNT(*) FROM artifacts WHERE investigator_timeline=1").fetchone()[0],
            "investigator_distinct_events":con.execute("SELECT COUNT(DISTINCT event_key) FROM artifacts WHERE investigator_timeline=1").fetchone()[0],
            "highlights_timeline_observations":con.execute("""SELECT COUNT(*) FROM artifacts
                 WHERE investigator_timeline=1 AND timeline_priority='high'""").fetchone()[0],
            "highlights_distinct_events":con.execute("""SELECT COUNT(DISTINCT event_key) FROM artifacts
                 WHERE investigator_timeline=1 AND timeline_priority='high'""").fetchone()[0],
            "comprehensive_timestamped_observations":con.execute("SELECT COUNT(*) FROM artifacts WHERE source_type='normalized' AND timestamp_status='parsed_utc'").fetchone()[0],
            "comprehensive_distinct_events":con.execute("SELECT COUNT(DISTINCT event_key) FROM artifacts WHERE source_type='normalized' AND timestamp_status='parsed_utc'").fetchone()[0],
            "timestamp_status":dict(con.execute("SELECT timestamp_status,COUNT(*) FROM artifacts WHERE source_type='normalized' GROUP BY timestamp_status")),
            "top_timestamped_not_in_original_timeline":[
                {"source_export":name,"count":n} for name,n in con.execute("""
                    SELECT source_export,COUNT(*) FROM artifacts WHERE source_type='normalized'
                     AND timestamp_status='parsed_utc' AND in_timeline=0
                    GROUP BY source_export ORDER BY COUNT(*) DESC LIMIT ?""",(top,))],
            "investigator_priority_distribution":dict(con.execute("""SELECT timeline_priority,COUNT(*)
                 FROM artifacts WHERE investigator_timeline=1 GROUP BY timeline_priority""")),
            "investigator_selection_reasons":dict(con.execute("""SELECT timeline_selection_reason,COUNT(*)
                 FROM artifacts WHERE source_type='normalized' AND investigator_timeline=1
                 GROUP BY timeline_selection_reason""")),
            "original_timeline_suppressed_from_focus":con.execute("""SELECT COUNT(*) FROM artifacts
                 WHERE source_type='normalized' AND in_timeline=1 AND investigator_timeline=0""").fetchone()[0],
            "top_original_excluded_applications":[{"application":name,"count":n}
                for name,n in con.execute("""SELECT application,COUNT(*) FROM artifacts
                  WHERE in_timeline=1 AND investigator_timeline=0
                  GROUP BY application ORDER BY COUNT(*) DESC LIMIT ?""",(top,))],
            "top_investigator_applications":[{"application":name,"count":n}
                for name,n in con.execute("""SELECT application,COUNT(*) FROM artifacts
                  WHERE investigator_timeline=1 GROUP BY application ORDER BY COUNT(*) DESC LIMIT ?""",(top,))],
            "media_classification_issues":[{"record_id":rid,"reported_label":label,"issue":issue}
                for rid,label,issue in con.execute("SELECT record_id,reported_label,issue_code FROM media_classification_issues ORDER BY record_id LIMIT ?",(top,))],
            "note":"Counts are observations; distinct-event counts conservatively collapse identical parser records, not independent corroboration or actual user actions"
        }
    return result
