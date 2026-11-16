"""Read-only timelines derived from the forensic index; originals are unchanged.

Original: exactly upstream AURIX timeline membership.
Investigator: focused semantic actions, excluding routine telemetry and caches.
Highlights: communication/media evidence types, not suspiciousness scores.
Review: source-linked observations first, then bounded representative
        unlinked activity. All suppressed records remain available.
Comprehensive: all normalized records with parseable UTC timestamps.
Focus: all high-signal and non-browser investigator events, plus a clearly
       labeled bounded sample of ordinary browser visits per UTC day.
       The full browser history remains available in investigator/original.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3

from .evidence_index import InvestigationError
from .evidence_search import _open, _time_filter

# Presentation sampling, NOT evidence filtering. Change does not mutate DB.
BROWSER_DAILY_FOCUS_SAMPLE = 2
REVIEW_ROUTINE_MESSAGE_SAMPLE = 3  # per app / UTC day, unless source-linked
# These explicit link rules are independent evidence associations rather than
# duplicate file hashes or generic cache/system coincidences.
_REVIEW_LINK_RULES = ("message_download_url_v1", "message_contact_exact_identifier_v1")
_BROWSER_VISIT = "(a.application IN ('Chrome','Firefox') AND a.event_type IN ('web_visit','web_history'))"


def timeline_events(run:Path, *, view:str="investigator", application:str|None=None,
                    from_utc:str|None=None, to_utc:str|None=None, limit:int=50,
                    include_copies:bool=False, ascending:bool=True)->list[dict]:
    if view not in {"review","focus","original","investigator","highlights","comprehensive"}:
        raise InvestigationError("Timeline view must be review, focus, original, investigator, highlights or comprehensive")
    if not 1<=limit<=200:
        raise InvestigationError("Limit must be 1..200")
    predicate = {"original":"a.in_timeline=1", "investigator":"a.investigator_timeline=1",
                 "highlights":"a.investigator_timeline=1 AND a.timeline_priority='high'",
                 "focus":"a.investigator_timeline=1",
                 "review":"a.investigator_timeline=1",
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
    if view in {"focus", "review"} and not application:
        # Only ordinary Chrome/Firefox navigation gets sampled. Significant
        # communication/media events and other applications are never capped.
        # Sampling takes place across the whole UTC day, before date filters;
        # date-range selections therefore cannot change which rows represent
        # that day. All records remain searchable in other views.
        keep_linked = (" OR EXISTS (SELECT 1 FROM relationships rel "
                       "WHERE (rel.left_record_id=a.record_id OR rel.right_record_id=a.record_id) "
                       "AND rel.rule_id IN ('message_download_url_v1'))"
                       if view == "review" else "")
        conditions.append(f"""(NOT {_BROWSER_VISIT}{keep_linked} OR a.record_id IN (
            SELECT record_id FROM (
                SELECT record_id, ROW_NUMBER() OVER (
                    PARTITION BY application,substr(timestamp_utc,1,10)
                    ORDER BY timestamp_utc,record_id) AS sample_rank
                FROM artifacts
                WHERE investigator_timeline=1 AND application IN ('Chrome','Firefox')
                  AND event_type IN ('web_visit','web_history')
            ) WHERE sample_rank <= {BROWSER_DAILY_FOCUS_SAMPLE}
        ))""")
    if view == "review" and not application:
        # Do not fill the investigator's opening screen with thousands of
        # routine, uncorroborated messages. A representative daily selection
        # is presentation-only; linked messages are never sampled away.
        conditions.append(f"""(a.event_type NOT LIKE 'message_%'
            OR EXISTS (SELECT 1 FROM relationships rel WHERE
                (rel.left_record_id=a.record_id OR rel.right_record_id=a.record_id)
                AND rel.rule_id IN ('message_download_url_v1','message_contact_exact_identifier_v1'))
            OR a.record_id IN (SELECT record_id FROM (
               SELECT record_id,ROW_NUMBER() OVER (
                   PARTITION BY application,substr(timestamp_utc,1,10)
                   ORDER BY timestamp_utc DESC,record_id) AS rank_in_day
               FROM artifacts WHERE investigator_timeline=1 AND event_type LIKE 'message_%'
            ) WHERE rank_in_day <= {REVIEW_ROUTINE_MESSAGE_SAMPLE}))""")
    if not include_copies:
        conditions.append("(a.event_key IS NULL OR a.record_id = (SELECT MIN(b.record_id) FROM artifacts b WHERE b.event_key=a.event_key))")
    order="ASC" if ascending else "DESC"
    link_sql = """EXISTS (SELECT 1 FROM relationships rel
        WHERE (rel.left_record_id=a.record_id OR rel.right_record_id=a.record_id)
        AND rel.rule_id IN ('message_download_url_v1',
                            'message_contact_exact_identifier_v1'))"""
    review_sort = (f"""CASE WHEN {link_sql} THEN 0
        WHEN a.event_type IN ('download','download_indexed','media_indexed','call_log')
          OR a.event_type LIKE 'call_record_%' THEN 1
        WHEN a.event_type LIKE 'media_message_%' THEN 2
        WHEN a.event_type LIKE 'message_%' THEN 3
        ELSE 4 END ASC,""" if view == "review" else "")
    sql=f"""SELECT a.record_id,a.application,a.category,a.event_type,a.timestamp_utc,
        a.source_export,a.source_row,a.preview,a.in_timeline,a.investigator_timeline,
        a.event_key,a.source_context,a.timeline_selection_reason,a.timeline_priority
        FROM artifacts a WHERE {' AND '.join(conditions)}
        ORDER BY {review_sort} a.timestamp_utc {order},a.record_id LIMIT ?"""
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
            if view == "review":
                supported = bool(con.execute("""SELECT 1 FROM relationships WHERE
                    (left_record_id=? OR right_record_id=?)
                    AND rule_id IN ('message_download_url_v1',
                                    'message_contact_exact_identifier_v1') LIMIT 1""",
                    (row["record_id"], row["record_id"])).fetchone())
                row["review_basis"] = (
                    "exact_source_link" if supported else
                    "communication_or_media_type" if row["timeline_priority"] == "high" else
                    "representative_activity")
                row["review_note"] = (
                    "Relevance to investigator review; not suspiciousness or proof of activity"
                    "; original source and complete chronology are preserved")
            if view == "focus":
                row["focus_note"] = (
                    f"One of up to {BROWSER_DAILY_FOCUS_SAMPLE} representative browser visits "
                    "shown per UTC day; all visits remain in the investigator/original views"
                    if not application and row["application"] in {"Chrome","Firefox"}
                    and row["event_type"] in {"web_visit","web_history"}
                    else "Full source record retained; follow record ID for details"
                )
        return result


def timeline_audit(run:Path, top:int=15)->dict:
    with closing(_open(run)) as con:
        counts=dict(con.execute("SELECT key,value FROM metadata"))
        result={
            "source_timeline_unchanged":True,
            "focus_browser_sample_per_utc_day": BROWSER_DAILY_FOCUS_SAMPLE,
            "focus_is_presentation_only": True,
            "review_is_presentation_only": True,
            "review_routine_messages_sample_per_app_utc_day": REVIEW_ROUTINE_MESSAGE_SAMPLE,
            "review_exact_linked_records": con.execute("""SELECT COUNT(*) FROM artifacts a
                WHERE investigator_timeline=1 AND EXISTS (
                    SELECT 1 FROM relationships rel
                    WHERE (rel.left_record_id=a.record_id OR rel.right_record_id=a.record_id)
                    AND rel.rule_id IN ('message_download_url_v1',
                                        'message_contact_exact_identifier_v1'))""").fetchone()[0],
            "browser_navigation_observations": con.execute("""SELECT COUNT(*) FROM artifacts
                WHERE investigator_timeline=1 AND application IN ('Chrome','Firefox')
                  AND event_type IN ('web_visit','web_history')""").fetchone()[0],
            "browser_navigation_in_focus_sample": con.execute("""SELECT COALESCE(SUM(MIN(n, ?)),0)
                FROM (SELECT COUNT(*) AS n FROM artifacts
                WHERE investigator_timeline=1 AND application IN ('Chrome','Firefox')
                  AND event_type IN ('web_visit','web_history')
                GROUP BY application,substr(timestamp_utc,1,10))""", (BROWSER_DAILY_FOCUS_SAMPLE,)).fetchone()[0],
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
