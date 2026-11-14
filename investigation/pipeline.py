"""End-to-end offline investigation build and read-only verification."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
import tempfile

from .evidence_index import build_index, file_sha256, read_json, InvestigationError, _safe_root, SCHEMA_VERSION
from .correlation_engine import correlate
from .general_discovery import discover


def _write_jsonl(con:sqlite3.Connection, table:str, path:Path)->None:
    if table=="relationships":
        columns="relationship_id,left_record_id,right_record_id,rule_id,strength,explanation,shared_kind,shared_value"
        order="relationship_id"
    elif table=="findings":
        columns="finding_id,rule_id,kind,title,explanation,strength,is_ai_generated,evidence_ids_json"
        order="finding_id"
    else:
        raise ValueError("Unexpected export table")
    with path.open("w",encoding="utf-8",newline="\n") as f:
        con.row_factory=sqlite3.Row
        for row in con.execute(f"SELECT {columns} FROM {table} ORDER BY {order}"):
            d=dict(row)
            if table=="findings":
                d["evidence_ids"]=json.loads(d.pop("evidence_ids_json"))
            f.write(json.dumps(d,ensure_ascii=False,sort_keys=True,separators=(",",":"))+"\n")
        f.flush()
        os.fsync(f.fileno())


def _stage_path(out:Path,suffix:str)->Path:
    fd,name=tempfile.mkstemp(prefix=".aurix-investigation-",suffix=suffix,dir=out)
    os.close(fd)
    return Path(name)


def build(run_dir:str|Path, indicators_file:str|Path|None=None)->dict:
    run=_safe_root(Path(run_dir))
    indicators=Path(indicators_file).expanduser().resolve() if indicators_file else None
    print("Building read-only source-linked evidence index...",flush=True)
    temp_db,summary=build_index(run)
    out=run/"investigation"
    tmp_files:dict[str,Path]={}
    try:
        with closing(sqlite3.connect(temp_db)) as con:
            con.execute("PRAGMA foreign_keys=ON")
            print("Correlating exact cross-source identifiers...",flush=True)
            relationships=correlate(con)
            print("Running General Discovery rules...",flush=True)
            finding_stats=discover(con,run,indicators)
            con.commit()
            bad=con.execute("PRAGMA integrity_check").fetchone()[0]
            if bad!="ok":
                raise InvestigationError(f"Investigation SQLite integrity check failed: {bad}")
            fk=con.execute("PRAGMA foreign_key_check").fetchall()
            if fk:raise InvestigationError(f"Broken relationship keys: {len(fk)}")
            summary.update({
                "schema_version":SCHEMA_VERSION, "case_id":read_json(run/"normalized"/"normalization_summary.json")["case_id"], "run_id":run.name,
                "relationships":relationships,"discovery":finding_stats,
                "generated_at_utc":datetime.now(timezone.utc).isoformat(),
                "source_files_unmodified":True,
                "derived_timeline": {
                    "investigator_record_count": con.execute("SELECT COUNT(*) FROM artifacts WHERE investigator_timeline=1").fetchone()[0],
                    "investigator_distinct_events": con.execute("SELECT COUNT(DISTINCT event_key) FROM artifacts WHERE investigator_timeline=1").fetchone()[0],
                    "all_timestamped_records": con.execute("SELECT COUNT(*) FROM artifacts WHERE source_type='normalized' AND timestamp_status='parsed_utc'").fetchone()[0],
                    "highlight_record_count":con.execute("""SELECT COUNT(*) FROM artifacts
                        WHERE investigator_timeline=1 AND timeline_priority='high'""").fetchone()[0],
                    "original_timeline_records":summary["timeline_records"],
                    "original_timeline_excluded_from_focus":con.execute("""SELECT COUNT(*) FROM artifacts
                        WHERE in_timeline=1 AND investigator_timeline=0""").fetchone()[0],
                    "source_timeline_modified":False,
                },
                "media_classification_issues":con.execute("SELECT COUNT(*) FROM media_classification_issues").fetchone()[0],
                "investigation_design":{
                    "general_discovery":"AI indicators and explicit evidence relationships; not proof of suspicious conduct",
                    "specific_search":"Field-ranked investigator queries with source and match explanations",
                    "technical_duplicates":"Browse separately with the groups command",
                    "bounded_correlations":True,
                    "cloud_requests":False,
                },
                "interpretation_notes":[
                    "Findings are investigative leads, not determinations of criminal conduct",
                    "Gemini image detections are unverified model interpretations",
                    "No timezone is inferred for timestamp-uncertain records",
                    "Root access / system logs remain searchable but are not user behavior by default",
                    "Existing normalized, timeline and Gemini files are never written by this module",
                ],
            })
            for table,filename in (("relationships","correlations.jsonl"),("findings","findings.jsonl")):
                p=_stage_path(out,".jsonl")
                tmp_files[filename]=p
                _write_jsonl(con,table,p)
                summary[filename+"_sha256"]=file_sha256(p)
            p=_stage_path(out,".json")
            tmp_files["investigation_summary.json"]=p
            p.write_text(json.dumps(summary,indent=2,ensure_ascii=False,sort_keys=True)+"\n",encoding="utf-8")
        # Recheck input evidence after processing to detect concurrent modification.
        normalized=run/"normalized"/"forensic_records.jsonl"
        source_summary=read_json(run/"normalized"/"normalization_summary.json")
        if file_sha256(normalized)!=source_summary.get("forensic_records_jsonl_sha256"):
            raise InvestigationError("Normalized evidence changed during investigation build")
        timeline_summary=run/"timeline"/"timeline_summary.json"
        timeline_jsonl=run/"timeline"/"timeline_events.jsonl"
        if timeline_summary.is_file() and timeline_jsonl.is_file():
            expected=read_json(timeline_summary).get("timeline_events_jsonl_sha256")
            if expected and file_sha256(timeline_jsonl)!=expected:
                raise InvestigationError("Timeline source hash mismatch")
        img=run/"image-auto-gemini"/"findings.jsonl"
        if img.is_file():
            with closing(sqlite3.connect(temp_db.as_uri()+"?mode=ro",uri=True)) as c:
                expected=dict(c.execute("SELECT key,value FROM metadata")).get("gemini_sha256")
            if expected and file_sha256(img)!=expected:
                raise InvestigationError("Gemini findings changed during investigation build")
        # Publish the summary last as a completion marker for the derived outputs.
        for filename,p in tmp_files.items():
            if filename != "investigation_summary.json":
                os.replace(p,out/filename)
        os.replace(temp_db,out/"investigation.db")
        os.replace(tmp_files["investigation_summary.json"],out/"investigation_summary.json")
        return summary
    finally:
        temp_db.unlink(missing_ok=True)
        for p in tmp_files.values():p.unlink(missing_ok=True)


def verify(run_dir:str|Path)->dict:
    run=_safe_root(Path(run_dir))
    out=run/"investigation"
    db=out/"investigation.db"
    if not db.is_file():raise InvestigationError("No investigation.db found")
    with closing(sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)) as con:
        integrity=con.execute("PRAGMA integrity_check").fetchone()[0]
        keys=dict(con.execute("SELECT key,value FROM metadata"))
        normalized=con.execute("SELECT COUNT(*) FROM artifacts WHERE source_type='normalized'").fetchone()[0]
        gemini=con.execute("SELECT COUNT(*) FROM artifacts WHERE source_type='gemini'").fetchone()[0]
        indexed=con.execute("SELECT COUNT(*) FROM artifact_search").fetchone()[0]
        indexed_timeline=con.execute("SELECT COUNT(*) FROM artifacts WHERE in_timeline=1").fetchone()[0]
        derived_count=con.execute("SELECT COUNT(*) FROM artifacts WHERE investigator_timeline=1").fetchone()[0]
        conflicts=con.execute("SELECT COUNT(*) FROM media_classification_issues").fetchone()[0]
        bad_conflicts=con.execute("""SELECT COUNT(*) FROM media_classification_issues i LEFT JOIN artifacts a
                 ON i.record_id=a.record_id WHERE a.record_id IS NULL""").fetchone()[0]
        missing_rel=con.execute("""SELECT COUNT(*) FROM relationships r
          LEFT JOIN artifacts a ON a.record_id=r.left_record_id
          LEFT JOIN artifacts b ON b.record_id=r.right_record_id
          WHERE a.record_id IS NULL OR b.record_id IS NULL""").fetchone()[0]
        missing_entity=con.execute("""SELECT COUNT(*) FROM artifact_entities x
          LEFT JOIN artifacts a ON x.record_id=a.record_id
          LEFT JOIN entities e ON x.entity_id=e.entity_id
          WHERE a.record_id IS NULL OR e.entity_id IS NULL""").fetchone()[0]
        grouped=con.execute("SELECT media_sha256,member_count,record_ids_json FROM media_groups").fetchall()
        path_groups=con.execute("SELECT media_path,member_count,record_ids_json FROM media_path_groups").fetchall()
        actual_finding_refs={r[0] for r in con.execute("SELECT record_id FROM artifacts")}
        missing_findings=sum(1 for (item,) in con.execute("SELECT evidence_ids_json FROM findings")
                             for rid in json.loads(item) if rid not in actual_finding_refs)
        missing_groups=sum(1 for sha,count,values in grouped+path_groups
                           if len(json.loads(values))!=count or
                           any(v not in actual_finding_refs for v in json.loads(values)))
        if keys.get("run_id")!=run.name:raise InvestigationError("Index belongs to another run")
        if keys.get("schema_version")!=SCHEMA_VERSION:raise InvestigationError("Outdated investigation schema; rebuild")
    source_hash=file_sha256(run/"normalized"/"forensic_records.jsonl")
    expected=read_json(run/"normalized"/"normalization_summary.json").get("forensic_records_jsonl_sha256")
    if expected and expected!=source_hash:
        raise InvestigationError("Normalized original source SHA-256 mismatch")
    if keys.get("normalized_sha256")!=source_hash:
        raise InvestigationError("Index source hash no longer matches the case")
    image_file=run/"image-auto-gemini"/"findings.jsonl"
    if image_file.is_file():
        if keys.get("gemini_sha256")!=file_sha256(image_file):
            raise InvestigationError("Gemini evidence changed since investigation indexing")
    elif gemini:
        raise InvestigationError("Indexed Gemini findings file is missing")
    result={
        "sqlite_integrity":integrity,
        "normalized_records":normalized,
        "timeline_records":indexed_timeline,
        "investigator_timeline_records":derived_count,
        "media_classification_issues":conflicts,
        "gemini_records":gemini,
        "fts_documents":indexed,
        "missing_relationship_refs":missing_rel,
        "missing_entity_refs":missing_entity,
        "missing_finding_refs":missing_findings,
        "invalid_media_groups":missing_groups,
        "media_groups":len(grouped),
        "media_path_groups":len(path_groups),
        "original_normalized_sha256_verified":True,
        "original_gemini_sha256_verified":bool(image_file.is_file()) if gemini else None,
    }
    summary=read_json(out/"investigation_summary.json")
    if summary.get("normalized_records")!=normalized or summary.get("timeline_records")!=indexed_timeline or summary.get("gemini_records")!=gemini:
        raise InvestigationError("Investigation summary and indexed record counts disagree")
    if (summary.get("derived_timeline") or {}).get("investigator_record_count") != derived_count:
        raise InvestigationError("Derived timeline counts disagree")
    if summary.get("media_classification_issues") != conflicts:
        raise InvestigationError("Media quality audit counts disagree")
    for filename in ("correlations.jsonl","findings.jsonl"):
        expected=summary.get(filename+"_sha256")
        if expected and file_sha256(out/filename)!=expected:
            raise InvestigationError(f"Generated {filename} hash mismatch")
    if (integrity!="ok" or missing_rel or missing_entity or missing_findings or missing_groups or bad_conflicts
        or indexed!=(normalized+gemini)
        or normalized!=int(keys.get("normalized_records",-1))
        or indexed_timeline!=int(keys.get("timeline_records",-1))):
        raise InvestigationError(f"Investigation verification failed: {result}")
    return result
