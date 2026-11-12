"""Investigator-facing Specific Search, source/provenance details and discovery views."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import sqlite3

from .entity_extractor import normalized_url, normalized_media_path
from .evidence_index import InvestigationError, file_sha256, read_json


def _open(run: Path):
    db=run/"investigation"/"investigation.db"
    if not db.is_file():
        raise InvestigationError("Investigation index missing; run python -m investigation build first")
    if db.is_symlink():
        raise InvestigationError("Refusing linked investigation index")
    return sqlite3.connect(db.as_uri()+"?mode=ro",uri=True)


def _fts(query: str)->str:
    # Wholly quoted tokens avoid FTS operators in investigator-provided text.
    tokens=re.findall(r"\w+",query,flags=re.UNICODE)
    if not tokens:raise InvestigationError("Query needs at least one letter or number")
    if len(tokens)>12:raise InvestigationError("Query must contain at most 12 terms")
    return " AND ".join('"'+t.replace('"','""')+'"' for t in tokens)


def _time_filter(value: str)->str:
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}",value):
        try:datetime.strptime(value,"%Y-%m-%d")
        except ValueError as exc: raise InvestigationError("Invalid calendar date") from exc
        return value
    try:
        parsed=datetime.fromisoformat(value.replace("Z","+00:00"))
        if parsed.tzinfo is None:raise ValueError("timezone required")
        return parsed.isoformat()
    except ValueError as exc:
        raise InvestigationError("UTC filter requires YYYY-MM-DD or timezone-aware ISO datetime") from exc


FIELD_NAMES=("title","body","url","media","metadata","source")
FIELD_LABELS={"title":"Title/name","body":"Message or description","url":"URL or link",
              "media":"Media name/path or AI label","metadata":"Structured metadata",
              "source":"Source export or artifact type"}


def search(run:Path,*,query:str|None=None,application:str|None=None,
           category:str|None=None,from_utc:str|None=None,to_utc:str|None=None,
           source_type:str|None=None,only_timeline:bool=False,limit:int=20,
           entity_kind:str|None=None,entity_value:str|None=None,
           include_system:bool=False,group_media:bool=False)->list[dict]:
    if not 1<=limit<=200:raise InvestigationError("Limit must be 1..200")
    conditions=[];args=[]
    if query:
        conditions.append("artifact_search MATCH ?")
        args.append(_fts(query))
    if application:
        conditions.append("a.application = ? COLLATE NOCASE");args.append(application)
    if category:
        conditions.append("a.category = ? COLLATE NOCASE");args.append(category)
    if source_type:
        if source_type not in ("normalized","gemini"):
            raise InvestigationError("Source must be normalized or gemini")
        conditions.append("a.source_type=?");args.append(source_type)
    if from_utc:
        conditions.append("julianday(a.timestamp_utc) >= julianday(?)")
        args.append(_time_filter(from_utc))
    if to_utc:
        conditions.append("julianday(a.timestamp_utc) < julianday(?)")
        args.append(_time_filter(to_utc))
    if bool(entity_kind) != bool(entity_value):
        raise InvestigationError("Both entity-kind and entity-value are required")
    if entity_kind:
        if entity_kind not in {"url","email","phone","sha256","media_path"}:
            raise InvestigationError("Entity kind must be url, email, phone, sha256 or media_path")
        value=entity_value.strip()
        if entity_kind=="url":
            value=normalized_url(value)
            if value is None: raise InvestigationError("Invalid URL")
        elif entity_kind=="media_path":
            value=normalized_media_path(value)
            if not value:raise InvestigationError("Invalid Android media path")
        elif entity_kind=="phone":
            digits=re.sub(r"\D","",value)
            if not value.startswith("+") or not 9<=len(digits)<=15:
                raise InvestigationError("Phone must use +countrycode format")
            value="+"+digits
        elif entity_kind in {"email","sha256"}:
            value=value.casefold()
        conditions.append("""EXISTS(SELECT 1 FROM artifact_entities ae JOIN entities e
            ON ae.entity_id=e.entity_id WHERE ae.record_id=a.record_id
            AND e.kind=? AND e.value=?)""")
        args.extend((entity_kind,value))
    if only_timeline:conditions.append("a.in_timeline=1")
    # Search system/collection logs intentionally with --include-system or
    # a specific app/category; this only suppresses them from broad results.
    if not include_system and not application and not category:
        conditions.append("a.category <> 'root_access' AND a.application <> 'Magisk / System'")
    where=" WHERE "+" AND ".join(conditions) if conditions else ""
    join=" JOIN artifact_search ON a.rowid=artifact_search.rowid" if query else ""
    selected=("a.record_id,a.application,a.category,a.event_type,a.timestamp_utc,"
              "a.timestamp_status,a.source_export,a.source_row,a.preview,a.in_timeline,"
              "a.source_type,a.source_context,a.source_artifact_hint,a.source_artifact_verified,a.investigator_timeline")
    if query:
        snippet_cols=",".join(f"snippet(artifact_search,{i},'⟦','⟧','...',16) AS match_{name}"
                              for i,name in enumerate(FIELD_NAMES,1))
        sql=(f"SELECT {selected},{snippet_cols} FROM artifacts a{join}{where} "
             "ORDER BY bm25(artifact_search,0.0,10.0,8.0,7.0,6.0,1.2,0.1),a.record_id LIMIT ?")
    else:
        sql=f"SELECT {selected} FROM artifacts a{join}{where} ORDER BY a.timestamp_utc DESC,a.record_id LIMIT ?"
    # Fetch more raw candidates when grouping; preserve underlying record IDs.
    args.append(min(max(limit*12,limit),2400) if group_media else limit)
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        rows=[dict(r) for r in con.execute(sql,args)]
    for row in rows:
        matched=[]
        for field in FIELD_NAMES:
            snippet=row.pop("match_"+field,None)
            if snippet and "⟦" in snippet:
                matched.append({"field":field,"reason":FIELD_LABELS[field],"snippet":snippet[:300]})
        row["matches"]=matched
        row["match_reason"]=(matched[0]["reason"] if matched else
                             ("Exact indexed entity" if entity_kind else "Selected filters"))
        if row["source_type"]=="gemini":
            row["interpretation_note"]="Unverified Gemini model interpretation, not an established fact"
    if group_media:
        result=[];existing={}
        with closing(_open(run)) as con:
            for row in rows:
                keyrow=con.execute("""SELECT e.kind,e.value FROM artifact_entities ae
                    JOIN entities e ON e.entity_id=ae.entity_id WHERE ae.record_id=?
                    AND e.kind IN ('media_path','sha256')
                    ORDER BY CASE e.kind WHEN 'media_path' THEN 0 ELSE 1 END,e.value LIMIT 1""",
                    (row["record_id"],)).fetchone()
                if keyrow is None:
                    result.append(row)
                else:
                    key=tuple(keyrow)
                    if key not in existing:
                        row["media_group"]={"kind":key[0],"value":key[1],
                                            "record_ids":[row["record_id"]],"member_count":1}
                        existing[key]=row
                        result.append(row)
                    else:
                        parent=existing[key]["media_group"]
                        parent["record_ids"].append(row["record_id"])
                        parent["member_count"]+=1
        return result[:limit]
    return rows


def _source_file(run:Path,record:dict)->Path:
    rel=Path(record["jsonl_relpath"])
    source=(run/rel).resolve()
    if rel.is_absolute() or source.is_symlink() or not source.is_relative_to(run.resolve()):
        raise InvestigationError("Invalid source reference")
    if not source.is_file():raise InvestigationError("Original evidence JSONL not found")
    return source


def show(run:Path,record_id:str)->dict:
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        record_row=con.execute("SELECT * FROM artifacts WHERE record_id=?",(record_id,)).fetchone()
        if record_row is None:raise InvestigationError("Record not found")
        record=dict(record_row)
    source=_source_file(run,record)
    # Check full JSONL hash against the recorded index hash before lookup.
    if record["source_type"]=="normalized":
        with closing(_open(run)) as con:
            expected=dict(con.execute("SELECT key,value FROM metadata")).get("normalized_sha256")
    else:
        with closing(_open(run)) as con:
            expected=dict(con.execute("SELECT key,value FROM metadata")).get("gemini_sha256")
    if not expected or file_sha256(source)!=expected:
        raise InvestigationError("Evidence changed since index build; rebuild index")
    with source.open("rb") as f:
        f.seek(record["jsonl_offset"])
        data=json.loads(f.readline())
    expected_id=(data.get("record_id") if record["source_type"]=="normalized" else
                 "gemini:"+hashlib.sha256(str(data.get("source_path","")).encode("utf-8")).hexdigest())
    if expected_id!=record_id:
        raise InvestigationError("Index offset does not match evidence record")
    return {"index":record,"evidence":data,"provenance":{"source_jsonl_sha256":expected,
            "record_id_verified":True,"source_export_sha256":record.get("source_export_sha256")}}


def related(run:Path,record_id:str,limit:int=50)->list[dict]:
    if not 1<=limit<=200:raise InvestigationError("Limit must be 1..200")
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        return [dict(r) for r in con.execute("""
            SELECT r.relationship_id,r.rule_id,r.strength,r.explanation,r.shared_kind,
              CASE WHEN r.left_record_id=? THEN r.right_record_id ELSE r.left_record_id END AS related_record_id,
              a.application,a.category,a.timestamp_utc,a.source_export,a.source_context,a.preview
            FROM relationships r JOIN artifacts a ON a.record_id=(
              CASE WHEN r.left_record_id=? THEN r.right_record_id ELSE r.left_record_id END)
            WHERE r.left_record_id=? OR r.right_record_id=?
            ORDER BY CASE r.shared_kind WHEN 'media_path' THEN 0 WHEN 'url' THEN 1
              WHEN 'sha256' THEN 3 ELSE 2 END,related_record_id LIMIT ?""",
            (record_id,record_id,record_id,record_id,limit))]


def findings(run:Path,limit:int=30,kind:str|None=None,include_technical:bool=False)->list[dict]:
    if not 1<=limit<=200:raise InvestigationError("Limit must be 1..200")
    where=[];args=[]
    if kind:where.append("kind=?");args.append(kind)
    if not include_technical and not kind:where.append("kind <> 'technical_media_duplicate'")
    predicate=" WHERE "+" AND ".join(where) if where else ""
    with closing(_open(run)) as con:
        con.row_factory=sqlite3.Row
        rows=con.execute("""SELECT * FROM findings"""+predicate+""" ORDER BY
            CASE kind WHEN 'communication_media_link' THEN 0 WHEN 'cross_app_link' THEN 1
            WHEN 'keyword_indicator' THEN 2 WHEN 'ai_media_indicator' THEN 3 ELSE 4 END,
            CASE strength WHEN 'strong' THEN 0 WHEN 'moderate' THEN 1 ELSE 2 END,
            finding_id LIMIT ?""",(*args,limit))
        result=[]
        for r in rows:
            d=dict(r);d["evidence_ids"]=json.loads(d.pop("evidence_ids_json"));result.append(d)
        return result


def media_groups(run:Path,limit:int=30,kind:str="sha256")->list[dict]:
    if not 1<=limit<=200:raise InvestigationError("Limit must be 1..200")
    if kind not in {"sha256","path"}:raise InvestigationError("Group kind must be sha256 or path")
    table="media_groups" if kind=="sha256" else "media_path_groups"
    column="media_sha256" if kind=="sha256" else "media_path"
    with closing(_open(run)) as con:
        return [{"key_kind":kind,"value":key,"member_count":n,"evidence_ids":json.loads(ids),
                 "applications":json.loads(apps),
                 "classification":"exact_media_bytes" if kind=="sha256" else "same_path_observations"}
                for key,n,ids,apps in con.execute(f"""SELECT {column},member_count,
                    record_ids_json,source_applications_json FROM {table}
                    ORDER BY member_count DESC,{column} LIMIT ?""",(limit,))]


def stats(run:Path)->dict:
    with closing(_open(run)) as con:
        meta=dict(con.execute("SELECT key,value FROM metadata"))
        return {"case_id":meta.get("case_id"),"run_id":meta.get("run_id"),
                "schema_version":meta.get("schema_version"),
                "normalized_records":int(meta.get("normalized_records",0)),
                "timeline_records":int(meta.get("timeline_records",0)),
                "investigator_timeline_observations":con.execute("SELECT COUNT(*) FROM artifacts WHERE investigator_timeline=1").fetchone()[0],
                "media_classification_issues":con.execute("SELECT COUNT(*) FROM media_classification_issues").fetchone()[0],
                "gemini_records":int(meta.get("gemini_records",0)),
                "relationships":con.execute("SELECT COUNT(*) FROM relationships").fetchone()[0],
                "media_duplicate_groups":con.execute("SELECT COUNT(*) FROM media_groups").fetchone()[0],
                "media_path_groups":con.execute("SELECT COUNT(*) FROM media_path_groups").fetchone()[0],
                "findings":con.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
                "by_finding_kind":dict(con.execute("SELECT kind,COUNT(*) FROM findings GROUP BY kind")),
                "by_relationship_type":dict(con.execute("SELECT shared_kind,COUNT(*) FROM relationships GROUP BY shared_kind")),
                "by_application":dict(con.execute("SELECT application,COUNT(*) FROM artifacts GROUP BY application ORDER BY COUNT(*) DESC"))}
