"""General Discovery: source-linked, categorized investigative leads.

Technical duplicate media groups are browsable separately; no AI label is
presented as confirmed evidence of wrongdoing or real-world weapon presence.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3

from .evidence_index import InvestigationError

OBJECT_LABELS={"handgun","rifle","firearm_generic","knife","grenade",
               "explosive_device","ammunition"}


def _make_finding(con:sqlite3.Connection,rule:str,kind:str,title:str,description:str,
                  strength:str,record_ids:list[str],is_ai:bool)->None:
    keys=sorted(set(record_ids))
    if not keys:return
    fingerprint=json.dumps([rule,title,keys],separators=(",",":"),ensure_ascii=False)
    finding_id=hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()
    con.execute("""INSERT OR IGNORE INTO findings(
        finding_id,rule_id,kind,title,explanation,strength,is_ai_generated,evidence_ids_json)
        VALUES(?,?,?,?,?,?,?,?)""",(
        finding_id,rule,kind,title,description,strength,int(is_ai),json.dumps(keys)))


def _terms(path:Path|None)->list[str]:
    if path is None:return []
    try:obj=json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError,ValueError) as exc:
        raise InvestigationError(f"Cannot load indicators file: {exc}") from exc
    if not isinstance(obj,dict) or not isinstance(obj.get("terms"),list):
        raise InvestigationError('Indicators format: {"terms":["word or phrase"]}')
    return sorted({v.strip() for v in obj["terms"] if isinstance(v,str) and 2<=len(v.strip())<=80})[:30]


def _phrase(term:str)->str:
    import re
    tokens=re.findall(r"\w+",term,flags=re.UNICODE)
    return '"'+' '.join(tokens).replace('"','""')+'"' if tokens else ''


def discover(con:sqlite3.Connection,run:Path,indicators:Path|None=None)->dict:
    """Produce leads based on identifiable rules; do not claim criminality."""
    for left,right,rule,kind,strength,explanation in con.execute("""
        SELECT left_record_id,right_record_id,rule_id,shared_kind,strength,explanation
        FROM relationships ORDER BY relationship_id LIMIT 5000
    """):
        if kind=="sha256":
            # Repeated content is a technical group, not an incident.
            continue
        if kind=="media_path":
            cats={r[0] for r in con.execute("SELECT category FROM artifacts WHERE record_id IN (?,?)",(left,right))}
            if not (cats & {"discord","discord_cache","sms","messages","whatsapp",
                           "telegram","snapchat","instagram","messenger","email"}):
                # Shared media index references belong in groups, not discoveries.
                continue
        # A generic message-to-browser URL match is an association, not an
        # investigative finding.  Routine links (social/video/sign-in/docs)
        # can match without relevant conversation or media context. Preserve
        # every match in `relationships` for user-directed searches, but do
        # not automatically promote ANY browser URL match to a case finding.
        # Relevance needs independent evidence or explicit case criteria;
        # URL equality and timestamp proximity alone do not qualify.
        if kind == "url" and rule != "message_download_url_v1":
            continue
        # Keep weak relationships browsable via `related`, but do not promote
        # repeated URLs months apart into investigative leads.
        if strength == "weak":
            continue
        finding_kind=("communication_contact_link" if rule=="message_contact_exact_identifier_v1" else
                      "communication_media_link" if rule=="message_download_url_v1" or kind=="media_path" else
                      "cross_app_link")
        _make_finding(con,rule,finding_kind,
                      "Shared exact " + kind,explanation,strength,[left,right],False)

    # Group repeated Gemini interpretations by exact source content where a
    # verified hash exists; provenance of each path is retained in evidence_ids.
    img_file=run/"image-auto-gemini"/"findings.jsonl"
    if img_file.is_file():
        grouped:dict[tuple[str,str,str],set[str]]={}
        with img_file.open("r",encoding="utf-8") as f:
            for line in f:
                if not line.strip():continue
                result=json.loads(line)
                if result.get("status") not in ("completed","reused"):continue
                pred=result.get("prediction") or {}
                if not isinstance(pred,dict):continue
                path=result.get("source_path")
                if not isinstance(path,str) or not path:continue
                record_id="gemini:"+hashlib.sha256(path.encode("utf-8")).hexdigest()
                src_hash=str(result.get("source_sha256") or "").lower()
                if not (len(src_hash)==64 and all(c in "0123456789abcdef" for c in src_hash)):
                    src_hash="path:"+record_id
                from .source_classification import image_label_conflicts
                conflicted={label for label,_ in image_label_conflicts(result)}
                for det in pred.get("detections") or []:
                    if not isinstance(det,dict):continue
                    label=str(det.get("category") or "").casefold()
                    presence=str(det.get("presence") or "").casefold()
                    if label in conflicted:
                        # Saved AI label remains searchable but is not presented
                        # as an investigative firearm lead when its own textual
                        # reasoning contradicts the label.
                        continue
                    if label not in OBJECT_LABELS or presence not in {
                        "real_object_in_scene","depiction_only","uncertain"}:
                        continue
                    grouped.setdefault((src_hash,label,presence),set()).add(record_id)
        for (_,label,presence),ids in sorted(grouped.items()):
            count=len(ids)
            explanation=(f"Gemini labeled {label!r} with presence={presence!r}. "
                         f"{count} source path(s) refer to the same reported media hash. "
                         "AI interpretation is unverified; not proof of a physical object or criminal activity.")
            _make_finding(con,"gemini_media_indicator_v2","ai_media_indicator",
                          f"AI media indicator: {label} ({presence})",explanation,
                          "unverified",list(ids),True)

    for term in _terms(indicators):
        phrase=_phrase(term)
        if not phrase:continue
        for (record_id,) in con.execute("""SELECT a.record_id FROM artifact_search s
            JOIN artifacts a ON a.rowid=s.rowid
            WHERE artifact_search MATCH ? AND a.source_type='normalized'
              AND a.category NOT IN ('root_access','settings','installed_apps')
              AND a.application!='Magisk / System' LIMIT 100""",(phrase,)):
            _make_finding(con,"investigator_keyword_v2","keyword_indicator",
                          f"Configured indicator: {term}",
                          "Investigator-defined text matched indexed evidence; source context required",
                          "unverified",[record_id],False)
    con.commit()
    breakdown=dict(con.execute("SELECT kind,COUNT(*) FROM findings GROUP BY kind"))
    return {"findings":sum(breakdown.values()),"by_kind":breakdown,
            "technical_media_groups":con.execute("SELECT COUNT(*) FROM media_groups").fetchone()[0],
            "technical_media_path_groups":con.execute("SELECT COUNT(*) FROM media_path_groups").fetchone()[0]}
