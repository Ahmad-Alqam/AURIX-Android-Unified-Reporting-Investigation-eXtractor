"""Build a source-linked, local SQLite/FTS5 investigation index from AURIX runs."""
from __future__ import annotations

from collections import Counter
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile

from .entity_extractor import extract_entities, extract_media_paths, normalized_media_path
from .source_classification import classify, event_key, image_label_conflicts, investigator_timeline_decision, timeline_priority

SCHEMA_VERSION = "2.6"
MAX_SEARCH_CHARS = 6500
MAX_PREVIEW_CHARS = 260


class InvestigationError(RuntimeError):
    pass


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def read_json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise InvestigationError(f"Cannot read JSON: {path}: {exc}") from exc


def _safe_root(run: Path) -> Path:
    run = run.expanduser().resolve()
    if not run.is_dir() or not run.name.startswith("run-"):
        raise InvestigationError("--run-dir must point to an existing run-*/ directory")
    return run


def _assert_readonly_source(path: Path, root: Path) -> None:
    if path.is_symlink() or not path.resolve().is_relative_to(root):
        raise InvestigationError(f"Refusing linked or external source: {path}")
    if not path.is_file():
        raise InvestigationError(f"Missing source: {path}")


def _application(source_export: str, category: str, raw: dict | None = None) -> str:
    name = source_export.casefold()
    cat = category.casefold()
    if isinstance(raw, dict):
        browser_name = str(raw.get("Browser Name", "")).casefold().strip()
        if browser_name in {"chrome", "google chrome"}:
            return "Chrome"
        if browser_name in {"firefox", "mozilla firefox"}:
            return "Firefox"
    if cat in {"discord", "discord_cache"} or "discord" in name:
        return "Discord"
    for word, value in (
        ("snapchat", "Snapchat"), ("whatsapp", "WhatsApp"),
        ("telegram", "Telegram"), ("instagram", "Instagram"),
        ("messenger", "Messenger"), ("signal", "Signal"),
        ("magisk", "Magisk / System"), ("firefox", "Firefox"),
        ("chrome", "Chrome"),         ("samsung", "Samsung / Android"),
    ):
        if word in name or (cat == word):
            return value
    if isinstance(raw, dict):
        profile = str(raw.get("Profile Path", "")).casefold()
        if "com.android.chrome" in profile:
            return "Chrome"
    if name.startswith("emulated storage metadata") and cat in {"photos","downloads","media","filesystem"}:
        return "Android Shared Storage"
    if cat == "root_access":
        return "Magisk / System"
    if cat == "sms":
        return "Android SMS"
    if cat == "call_history":
        return "Android Calls"
    if cat in {"browser", "browser_history", "browser_search", "chromium"}:
        return "Browser / Unspecified"
    if cat in {"installed_apps", "device_usage", "permissions", "device_info", "settings"}:
        return "Android System"
    return "Unknown source"


SENSITIVE_FIELDS = ("password", "passphrase", "access_token", "refresh_token",
                    "private_key", "api_key", "bearer", "cookie", "auth_token",
                    "authorization", "credential", "secret")
BODY_FIELDS = ("content", "body", "message", "description", "caption", "comment", "text")
TITLE_FIELDS = ("title", "name", "subject", "filename", "file name", "display name", "search term")
URL_FIELDS = ("url", "uri", "link", "referer")
MEDIA_FIELDS = ("attachment", "path", "image", "photo", "media", "file", "sha256", "hash")


def _field_group(key: str) -> str:
    key = key.casefold().strip()
    if any(v in key for v in URL_FIELDS): return "url"
    if any(v in key for v in BODY_FIELDS): return "body"
    if any(v in key for v in TITLE_FIELDS): return "title"
    if any(v in key for v in MEDIA_FIELDS): return "media"
    return "metadata"


def _record_text(rec: dict) -> tuple[str, dict[str,str]]:
    """Field-aware bounded FTS text, with provenance always in original JSONL.

    This is an index, not a redaction of original source material. We exclude
    obvious credential fields from the *index*, not from untouched evidence.
    """
    raw = rec.get("raw_data") or {}
    groups: dict[str,list[str]] = {k:[] for k in ("title", "body", "url", "media", "metadata", "source")}
    preview = ""
    preview_rank = 999
    if isinstance(raw, dict):
        for key, value in sorted(raw.items(),key=lambda kv:str(kv[0]).casefold()):
            key = str(key)
            if any(secret in key.casefold() for secret in SENSITIVE_FIELDS): continue
            if not isinstance(value, (str,int,float)): continue
            value = str(value).strip()
            if not value: continue
            group = _field_group(key)
            rank=(0 if key.casefold().strip() in {"content","body","message","description","text / filename / address","message text","message content"} else
                  1 if key.casefold().strip() in {"display name","file name","filename","title","subject"} else
                  2 if group=="url" else 3 if group=="media" else 4)
            if rank < preview_rank and group in ("body","title","url","media"):
                preview,preview_rank=value,rank
            # Keep a small per-field budget, to prevent giant metadata values.
            groups[group].append(f"{key}: {value[:3500]}")
    for name in ("actor","target"):
        value = rec.get(name)
        if isinstance(value,str) and value.strip():
            groups["metadata"].append(f"{name}: {value[:1500]}")
    groups["source"].append(str(rec.get("source_export") or ""))
    groups["source"].extend((str(rec.get("category") or ""),str(rec.get("event_type") or "")))
    if not preview: preview = str(rec.get("target") or rec.get("actor") or "")
    cleaned={k:" ".join(v)[:MAX_SEARCH_CHARS] for k,v in groups.items()}
    return re.sub(r"\s+", " ", preview)[:MAX_PREVIEW_CHARS], cleaned


def _source_context(application: str, source_export: str, raw: dict|None, *, gemini_path: str|None=None) -> str:
    if gemini_path is not None:
        normalized=gemini_path.replace("\\","/").casefold()
        if normalized.startswith(("/sdcard/", "/storage/emulated/", "data/media/")):
            return "Gemini finding from shared Android storage; originating application unverified"
        if normalized.startswith("deep-app-media/"):
            return "Gemini finding from derived application media; originating application unverified"
        return "Gemini-derived media finding; app attribution unverified"
    if source_export.strip().casefold() == "discord - cached messages (api cache).tsv":
        return ("ALEAPP Discord cached-message record: message metadata extracted from an "
                "HTTP API cache. The timestamp is from the message; presence in the cache "
                "does not prove the message was authored, sent or read on this device.")
    if isinstance(raw,dict):
        for key in ("Owner Package Name", "Owner Package", "Captured App"):
            owner=raw.get(key)
            if isinstance(owner,str) and owner.strip():
                return f"ALEAPP {source_export}; owner-package metadata: {owner.strip()[:140]} (not proven origin)"
    return f"ALEAPP export: {source_export}"


def _schema(con: sqlite3.Connection) -> None:
    con.executescript("""
        PRAGMA journal_mode=DELETE;
        PRAGMA synchronous=FULL;
        PRAGMA foreign_keys=ON;
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE artifacts(
            record_id TEXT PRIMARY KEY,
            source_type TEXT NOT NULL CHECK(source_type IN ('normalized','gemini')),
            case_id TEXT NOT NULL, run_id TEXT NOT NULL,
            application TEXT NOT NULL, category TEXT NOT NULL,
            event_type TEXT NOT NULL, record_type TEXT NOT NULL,
            timestamp_utc TEXT, timestamp_status TEXT NOT NULL,
            actor TEXT, target TEXT, source_export TEXT NOT NULL,
            source_export_sha256 TEXT, source_row INTEGER NOT NULL,
            source_artifact_hint TEXT, source_artifact_verified INTEGER NOT NULL,
            jsonl_relpath TEXT NOT NULL, jsonl_offset INTEGER NOT NULL,
            in_timeline INTEGER NOT NULL DEFAULT 0,
            investigator_timeline INTEGER NOT NULL DEFAULT 0,
            timeline_selection_reason TEXT NOT NULL DEFAULT 'not_selected',
            timeline_priority TEXT NOT NULL DEFAULT 'not_applicable',
            event_key TEXT,
            preview TEXT NOT NULL,
            source_context TEXT NOT NULL
        );
        CREATE INDEX artifacts_app_time ON artifacts(application,timestamp_utc);
        CREATE INDEX artifacts_category_time ON artifacts(category,timestamp_utc);
        CREATE INDEX artifacts_source ON artifacts(source_export,source_row);
        CREATE INDEX artifacts_time ON artifacts(timestamp_utc);
        CREATE INDEX artifacts_timeline ON artifacts(in_timeline);
        CREATE INDEX artifacts_investigator_time ON artifacts(investigator_timeline,timestamp_utc);
        CREATE INDEX artifacts_event_key ON artifacts(event_key,record_id);
        CREATE VIRTUAL TABLE artifact_search USING fts5(
            record_id UNINDEXED, title, body, url, media, metadata, source,
            tokenize='unicode61');
        CREATE TABLE entities(
            entity_id INTEGER PRIMARY KEY, kind TEXT NOT NULL, value TEXT NOT NULL,
            UNIQUE(kind,value)
        );
        CREATE TABLE artifact_entities(
            record_id TEXT NOT NULL REFERENCES artifacts(record_id),
            entity_id INTEGER NOT NULL REFERENCES entities(entity_id),
            PRIMARY KEY(record_id,entity_id)
        );
        CREATE INDEX artifact_entities_entity ON artifact_entities(entity_id);
        CREATE TABLE relationships(
            relationship_id TEXT PRIMARY KEY,
            left_record_id TEXT NOT NULL REFERENCES artifacts(record_id),
            right_record_id TEXT NOT NULL REFERENCES artifacts(record_id),
            rule_id TEXT NOT NULL, strength TEXT NOT NULL,
            explanation TEXT NOT NULL, shared_kind TEXT NOT NULL, shared_value TEXT NOT NULL,
            UNIQUE(left_record_id,right_record_id,rule_id,shared_kind,shared_value)
        );
        CREATE INDEX rel_left ON relationships(left_record_id);
        CREATE INDEX rel_right ON relationships(right_record_id);
        CREATE TABLE findings(
            finding_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, kind TEXT NOT NULL,
            title TEXT NOT NULL, explanation TEXT NOT NULL,
            strength TEXT NOT NULL, is_ai_generated INTEGER NOT NULL,
            evidence_ids_json TEXT NOT NULL
        );
        CREATE INDEX findings_rule ON findings(rule_id);
        CREATE TABLE media_groups(
            media_sha256 TEXT PRIMARY KEY, member_count INTEGER NOT NULL,
            record_ids_json TEXT NOT NULL, source_applications_json TEXT NOT NULL
        );
        CREATE TABLE media_classification_issues(
            record_id TEXT NOT NULL REFERENCES artifacts(record_id),
            reported_label TEXT NOT NULL, issue_code TEXT NOT NULL,
            PRIMARY KEY(record_id,reported_label,issue_code)
        );
        CREATE TABLE media_path_groups(
            media_path TEXT PRIMARY KEY, member_count INTEGER NOT NULL,
            record_ids_json TEXT NOT NULL, source_applications_json TEXT NOT NULL
        );
    """)


def _insert_artifact(con: sqlite3.Connection, rec: dict, *, source_type: str,
                     relpath: str, offset: int, in_timeline: bool,
                     text: dict[str,str], preview: str, application: str,
                     source_context: str, derived_category: str | None = None,
                     derived_event_type: str | None = None,
                     investigator_timeline: bool = False,
                     timeline_selection_reason: str = "not_selected",
                     derived_timeline_priority: str = "not_applicable",
                     derived_event_key: str | None = None) -> None:
    fields = (
        rec["record_id"], source_type, rec["case_id"], rec["run_id"],
        application, derived_category or str(rec.get("category") or "unknown"),
        derived_event_type or str(rec.get("event_type") or "unknown"), str(rec.get("record_type") or "observation"),
        rec.get("timestamp_utc"), str(rec.get("timestamp_status") or "missing"),
        str(rec.get("actor")) if rec.get("actor") is not None else None,
        str(rec.get("target")) if rec.get("target") is not None else None,
        str(rec.get("source_export") or ""), rec.get("source_export_sha256"),
        int(rec.get("source_row") or 0), rec.get("source_artifact_hint"),
        int(bool(rec.get("source_artifact_verified"))), relpath, offset,
        int(in_timeline), int(investigator_timeline), timeline_selection_reason, derived_timeline_priority, derived_event_key, preview, source_context,
    )
    cur = con.execute("""INSERT INTO artifacts(
        record_id,source_type,case_id,run_id,application,category,event_type,record_type,
        timestamp_utc,timestamp_status,actor,target,source_export,source_export_sha256,
        source_row,source_artifact_hint,source_artifact_verified,jsonl_relpath,jsonl_offset,
        in_timeline,investigator_timeline,timeline_selection_reason,timeline_priority,event_key,preview,source_context)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", fields)
    con.execute("""INSERT INTO artifact_search(
        rowid,record_id,title,body,url,media,metadata,source)
        VALUES(?,?,?,?,?,?,?,?)""", (
        cur.lastrowid,rec["record_id"],text["title"],text["body"],
        text["url"],text["media"],text["metadata"],text["source"]))


def _timeline_membership(run: Path) -> set[str]:
    p = run / "timeline" / "timeline.db"
    if p.is_file():
        _assert_readonly_source(p, run)
        # mode=ro also prevents WAL creation in the source directory
        with closing(sqlite3.connect(p.as_uri() + "?mode=ro", uri=True)) as con:
            return {row[0] for row in con.execute("SELECT record_id FROM timeline_events")}
    # A case without a timeline is still searchable; unknown membership is false.
    return set()


def _register_entity(con: sqlite3.Connection, rec_id: str, kind: str, value: str,
                     cache: dict[tuple[str,str],int] | None = None) -> None:
    key=(kind,value)
    entity_id=cache.get(key) if cache is not None else None
    if entity_id is None:
        con.execute("INSERT OR IGNORE INTO entities(kind,value) VALUES(?,?)", key)
        entity_id=con.execute("SELECT entity_id FROM entities WHERE kind=? AND value=?",key).fetchone()[0]
        if cache is not None:cache[key]=entity_id
    con.execute("INSERT OR IGNORE INTO artifact_entities(record_id,entity_id) VALUES(?,?)",
                (rec_id,entity_id))


def _load_normalized(con: sqlite3.Connection, run: Path, membership: set[str]) -> int:
    p = run / "normalized" / "forensic_records.jsonl"
    summary_path = run / "normalized" / "normalization_summary.json"
    for src in (p, summary_path):
        _assert_readonly_source(src, run)
    summary = read_json(summary_path)
    digest = file_sha256(p)
    expected = summary.get("forensic_records_jsonl_sha256")
    if expected and digest != expected:
        raise InvestigationError("Normalized evidence hash mismatch: refusing to index")
    case_id, run_id = summary.get("case_id"), summary.get("run_id")
    if run_id and run_id != run.name:
        raise InvestigationError("Normalization summary run ID does not match run folder")
    con.execute("INSERT INTO metadata(key,value) VALUES(?,?)", ("normalized_sha256",digest))
    con.execute("INSERT INTO metadata(key,value) VALUES(?,?)", ("case_id",str(case_id)))
    con.execute("INSERT INTO metadata(key,value) VALUES(?,?)", ("run_id",str(run_id)))
    count=0
    entity_cache:dict[tuple[str,str],int]={}
    with p.open("rb") as f:
        while True:
            offset=f.tell()
            line=f.readline()
            if not line:
                break
            if not line.strip():
                continue
            rec=json.loads(line)
            if rec.get("case_id") != case_id or rec.get("run_id") != run_id:
                raise InvestigationError(f"Record case/run mismatch at offset {offset}")
            preview,text=_record_text(rec)
            export=str(rec.get("source_export") or "")
            base_app=_application(export, str(rec.get("category") or ""),rec.get("raw_data"))
            identity=classify(export,str(rec.get("category") or ""),
                              str(rec.get("event_type") or ""),rec.get("raw_data"),base_app,
                              timestamp_status=str(rec.get("timestamp_status") or "missing"))
            in_original=rec["record_id"] in membership
            investigator,selection_reason=investigator_timeline_decision(
                identity,in_original=in_original,source_export=export,
                original_category=str(rec.get("category") or ""),
                record_type=str(rec.get("record_type") or "observation"),
                timestamp_status=str(rec.get("timestamp_status") or "missing"),
                timestamp_utc=rec.get("timestamp_utc"))
            has_utc=(rec.get("timestamp_status")=="parsed_utc" and bool(rec.get("timestamp_utc")))
            fingerprint=(event_key(application=identity.application,category=identity.category,
                                   event_type=identity.event_type,source_export=export,
                                   timestamp_utc=rec["timestamp_utc"],raw_data=rec.get("raw_data"),
                                   actor=rec.get("actor"),target=rec.get("target")) if has_utc else None)
            _insert_artifact(con,rec,source_type="normalized",
                             relpath="normalized/forensic_records.jsonl",offset=offset,
                             in_timeline=in_original,text=text,preview=preview,
                             application=identity.application,derived_category=identity.category,
                             derived_event_type=identity.event_type,
                             investigator_timeline=investigator,
                             timeline_selection_reason=selection_reason,
                             derived_timeline_priority=timeline_priority(
                                 event_type=identity.event_type, selected=investigator),
                             derived_event_key=fingerprint,
                             source_context=_source_context(identity.application,export,rec.get("raw_data")))
            # Forensic collection shell commands are searchable on explicit
            # request but must not generate misleading cross-source entities.
            if rec.get("category") != "root_access" and identity.application!="Magisk / System":
                for kind,value in extract_entities(rec.get("raw_data") or {},rec.get("actor"),rec.get("target"),category=rec.get("category") or ""):
                    _register_entity(con,rec["record_id"],kind,value,entity_cache)
                for value in extract_media_paths(rec.get("raw_data") or {},rec.get("target"),str(rec.get("category") or "")):
                    _register_entity(con,rec["record_id"],"media_path",value,entity_cache)
            count+=1
            if count%25000==0:
                con.commit()
                print(f"  Indexed {count:,} normalized records",flush=True)
    if count != int(summary.get("records_normalized",count)):
        raise InvestigationError("Normalized record count does not match summary")
    missing=membership.difference(row[0] for row in con.execute("SELECT record_id FROM artifacts"))
    if missing:
        raise InvestigationError(f"Timeline references {len(missing)} missing normalized records")
    con.execute("INSERT INTO metadata(key,value) VALUES(?,?)", ("normalized_records",str(count)))
    con.execute("INSERT INTO metadata(key,value) VALUES(?,?)", ("timeline_records",str(len(membership))))
    return count


def _load_gemini(con: sqlite3.Connection,run: Path) -> int:
    p=run/"image-auto-gemini"/"findings.jsonl"
    if not p.is_file():
        con.execute("INSERT INTO metadata(key,value) VALUES('gemini_status','not_available')")
        return 0
    _assert_readonly_source(p,run)
    summary=run/"image-auto-gemini"/"provenance.json"
    if summary.is_file():
        _assert_readonly_source(summary,run)
        s=read_json(summary)
        expected=s.get("findings_sha256")
        if expected and file_sha256(p)!=expected:
            raise InvestigationError("Gemini findings SHA-256 mismatch")
    case_id=dict(con.execute("SELECT key,value FROM metadata"))["case_id"]
    run_id=run.name
    count=0
    entity_cache:dict[tuple[str,str],int]={}
    with p.open("rb") as f:
        while True:
            offset=f.tell()
            line=f.readline()
            if not line: break
            if not line.strip(): continue
            data=json.loads(line)
            source_path=data.get("source_path")
            if not isinstance(source_path,str) or not source_path:
                continue
            prediction=data.get("prediction") or {}
            if not isinstance(prediction,dict):
                prediction={}
            detections=[d for d in prediction.get("detections",[]) if isinstance(d,dict)]
            labels=" ".join(str(d.get("category") or d.get("label") or "") for d in detections)
            conflicts=image_label_conflicts(data)
            notes=str(prediction.get("notes") or "")[:2000]
            reasons=" ".join(str(d.get("why") or "")[:400] for d in detections)
            presence=" ".join(str(d.get("presence") or "")[:80] for d in detections)
            source_hash=str(data.get("source_sha256") or "")
            digest=hashlib.sha256(source_path.encode("utf-8")).hexdigest()
            record_id="gemini:"+digest
            text={"title":str(prediction.get("scene_type") or ""),
                  "body":" ".join((str(prediction.get("description") or ""),notes,reasons))[:MAX_SEARCH_CHARS],
                  "url":"", "media":" ".join((source_path,labels,presence))[:MAX_SEARCH_CHARS],
                  "metadata":("Classification quality flag: " + ", ".join(v for _,v in conflicts)) if conflicts else "",
                  "source":"Gemini image analysis"}
            preview=f"{source_path} | {labels}"[:MAX_PREVIEW_CHARS]
            rec=dict(record_id=record_id,case_id=case_id,run_id=run_id,
                     category="ai_image",event_type="gemini_image_finding",record_type="observation",
                     timestamp_utc=None,timestamp_status="missing",actor=None,target=source_path,
                     source_export="image-auto-gemini/findings.jsonl",
                     source_export_sha256=None,source_row=count+1,
                     source_artifact_hint=source_path,source_artifact_verified=False)
            app=_application(source_path,"ai_image")
            if app=="Unknown source":
                normalized_path=source_path.replace("\\","/").casefold()
                if normalized_path.startswith(("/sdcard/","/storage/emulated/","data/media/")):
                    app="Android Shared Storage"
                elif normalized_path.startswith("deep-app-media/"):
                    app="Derived Application Media"
            _insert_artifact(con,rec,source_type="gemini",relpath="image-auto-gemini/findings.jsonl",
                             offset=offset,in_timeline=False,text=text,preview=preview,application=app,
                             source_context=_source_context(app,"image-auto-gemini/findings.jsonl",None,gemini_path=source_path)
                                + ("; conflicting firearm label and image description" if conflicts else ""))
            for reported,issue in conflicts:
                con.execute("INSERT OR IGNORE INTO media_classification_issues VALUES(?,?,?)",
                            (record_id,reported,issue))
            local_media = normalized_media_path(source_path)
            if local_media:
                _register_entity(con,record_id,"media_path",local_media)
            if len(source_hash)==64 and re.fullmatch(r"[a-fA-F0-9]{64}",source_hash):
                _register_entity(con,record_id,"sha256",source_hash.lower())
            count+=1
    con.execute("INSERT INTO metadata(key,value) VALUES('gemini_records',?)",(str(count),))
    con.execute("INSERT INTO metadata(key,value) VALUES('gemini_sha256',?)",(file_sha256(p),))
    return count


def build_index(run_dir: str | Path) -> tuple[Path,dict]:
    """Stages a new database and returns its staged location, leaving evidence untouched.

    Called by the CLI, which adds correlations/findings before publishing.
    """
    run=_safe_root(Path(run_dir))
    out=run/"investigation"
    if out.is_symlink():
        raise InvestigationError("Refusing symlink investigation output folder")
    out.mkdir(exist_ok=True)
    fd,temp=tempfile.mkstemp(prefix=".investigation-index-",suffix=".db",dir=out)
    os.close(fd)
    tmp=Path(temp)
    try:
        membership=_timeline_membership(run)
        with closing(sqlite3.connect(tmp)) as con:
            _schema(con)
            count=_load_normalized(con,run,membership)
            ai=_load_gemini(con,run)
            con.execute("INSERT INTO metadata(key,value) VALUES('schema_version',?)",(SCHEMA_VERSION,))
            con.commit()
            if con.execute("PRAGMA integrity_check").fetchone()[0]!="ok":
                raise InvestigationError("Investigation index failed SQLite integrity check")
        return tmp, {"normalized_records":count,"timeline_records":len(membership),"gemini_records":ai}
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
