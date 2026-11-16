"""Deterministic, bounded forensic links with typed rules and traceable sources.

Identical files are technical relationships, not suspicious incidents. No link
is created solely because two timestamps are close.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import sqlite3

MAX_RECORDS_PER_ENTITY = 30
MAX_RELATIONSHIPS = 10000
MAX_PAIRS_PER_ENTITY = 30
INDEPENDENT_APPLICATIONS = frozenset({
    "Discord", "WhatsApp", "Telegram", "Snapchat", "Instagram",
    "Messenger", "Signal", "Firefox", "Chrome", "Android SMS", "Android Calls",
    "Threema", "TikTok", "MEGA", "Viber", "Wire", "MeWe", "IMO", "Google Voice", "Burner",
})
COMMUNICATION_CATEGORIES = frozenset({
    "discord","discord_cache","sms","messages","whatsapp","telegram",
    "snapchat","instagram","messenger","email","social_media","communications"
})
MEDIA_CATEGORIES = frozenset({"photos","downloads","media","filesystem","ai_image","image","video"})


def _time_seconds(value: str | None) -> float | None:
    if not value: return None
    try:
        d=datetime.fromisoformat(value.replace("Z", "+00:00"))
        return d.timestamp() if d.tzinfo else None
    except (ValueError,TypeError,OverflowError):
        return None


def _rule(kind, left, right):
    """Return (rule,strength,kind) only for independently supported links."""
    a,app_a,origin_a,time_a,exp_a,cat_a,*extra_a=left
    b,app_b,origin_b,time_b,exp_b,cat_b,*extra_b=right
    event_a=extra_a[0] if extra_a else ""
    event_b=extra_b[0] if extra_b else ""
    if a==b: return None
    if kind=="sha256":
        if origin_a==origin_b=="normalized":return None
        return "exact_media_sha256_v2", "strong", "technical_duplicate"
    if kind=="media_path":
        if origin_a==origin_b=="normalized" and cat_a==cat_b:return None
        if cat_a not in MEDIA_CATEGORIES and cat_b not in MEDIA_CATEGORIES:return None
        if origin_a != "gemini" and origin_b != "gemini":
            if app_a==app_b or exp_a==exp_b:return None
        return "exact_media_path_v1", "strong", "media_reference"
    if kind in {"email", "phone"}:
        # Contacts are directory observations, not verified participants.
        # Require one explicit contact record and one actual communication
        # record. An exact shared identifier is a lead, NOT identity proof.
        def is_contact(exp, cat, event):
            exp = str(exp).casefold()
            return (cat in {"contacts", "contact"} or
                    event in {"contact_observation", "contact_record"} or
                    exp.startswith(("contacts.tsv", "contacts -", "address book")))
        def is_message(cat, event):
            return (cat in COMMUNICATION_CATEGORIES and cat != "discord_cache" and
                    (event.startswith(("message_", "media_message_", "call_record_")) or
                     event in {"sms_message", "mms_message", "whatsapp_message",
                               "telegram_message", "messenger_message"}))
        if ((is_contact(exp_a,cat_a,event_a) and is_message(cat_b,event_b)) or
            (is_contact(exp_b,cat_b,event_b) and is_message(cat_a,event_a))):
            if exp_a != exp_b and origin_a == origin_b == "normalized":
                return "message_contact_exact_identifier_v1", "moderate", "communication_contact"
    if kind=="url":
        # An exact URL observed in an independently attributed message and
        # browser visit is a WEAK, searchable technical association, not
        # evidence of case relevance, suspicion or a navigation action.
        # Cache endpoints, cookies, and generic API metadata are excluded.
        browser = lambda app, event: (app in {"Chrome", "Firefox"}
                                       and event in {"web_visit", "web_history"})
        message = lambda cat, event: (cat in COMMUNICATION_CATEGORIES
                                      and cat != "discord_cache"
                                      and (event.startswith(("message_", "media_message_"))
                                           or event in {"sms_message", "mms_message",
                                               "whatsapp_message", "telegram_message",
                                               "messenger_message", "discord_cached_message_record"}))
        if ((browser(app_a,event_a) and message(cat_b,event_b)) or
            (browser(app_b,event_b) and message(cat_a,event_a))):
            if app_a != app_b and origin_a == origin_b == "normalized":
                delta_a, delta_b = _time_seconds(time_a), _time_seconds(time_b)
                if (delta_a is not None and delta_b is not None
                        and abs(delta_a-delta_b) <= 86400):
                    return "message_browser_exact_url_v1", "weak", "communication_browsing"
        # Message attachment URL recorded again in Android Downloads is a
        # known cross-source association, not proof the message caused it.
        comm_download=(cat_a in COMMUNICATION_CATEGORIES and cat_b=="downloads") or (
                      cat_b in COMMUNICATION_CATEGORIES and cat_a=="downloads")
        if comm_download:
            return "message_download_url_v1", "moderate", "communication_media"
    if (app_a==app_b or app_a not in INDEPENDENT_APPLICATIONS or
        app_b not in INDEPENDENT_APPLICATIONS or exp_a==exp_b):
        return None
    return f"cross_application_exact_{kind}_v2", "weak", "cross_app_identifier"


def correlate(con: sqlite3.Connection) -> dict:
    counts={"relationships":0,"skipped_popular_entities":0,"candidate_entities":0,
            "candidate_pairs_skipped":0,"by_kind":{},"by_rule":{},
            "media_groups":0,"media_path_groups":0,"skipped_entity_frequency_total":0}
    groups=con.execute("""
        SELECT e.entity_id,e.kind,e.value,COUNT(*) AS frequency
        FROM entities e JOIN artifact_entities ae ON ae.entity_id=e.entity_id
        WHERE e.kind IN ('url','email','phone','sha256','media_path')
        GROUP BY e.entity_id HAVING frequency>1 ORDER BY e.kind,e.value
    """).fetchall()
    for entity_id,kind,value,freq in groups:
        counts["candidate_entities"]+=1
        if kind in ("sha256","media_path"):
            member_rows=con.execute("""SELECT a.record_id,a.application FROM artifact_entities ae
                JOIN artifacts a ON a.record_id=ae.record_id WHERE ae.entity_id=?
                ORDER BY a.record_id""",(entity_id,)).fetchall()
            table="media_groups" if kind=="sha256" else "media_path_groups"
            con.execute(f"INSERT OR IGNORE INTO {table} VALUES(?,?,?,?)",(
                value,len(member_rows),json.dumps([r[0] for r in member_rows]),
                json.dumps(sorted({r[1] for r in member_rows}))))
            counts["media_groups" if kind=="sha256" else "media_path_groups"]+=1
        if freq>MAX_RECORDS_PER_ENTITY:
            counts["skipped_popular_entities"]+=1
            counts["skipped_entity_frequency_total"]+=freq
            continue
        rows=con.execute("""SELECT a.record_id,a.application,a.source_type,
            a.timestamp_utc,a.source_export,a.category,a.event_type
            FROM artifact_entities ae JOIN artifacts a ON ae.record_id=a.record_id
            WHERE ae.entity_id=? ORDER BY a.record_id""",(entity_id,)).fetchall()
        accepted=0
        for i,left in enumerate(rows):
            for right in rows[i+1:]:
                if counts["relationships"]>=MAX_RELATIONSHIPS:
                    break
                rule=_rule(kind,left,right)
                if rule is None: continue
                if accepted>=MAX_PAIRS_PER_ENTITY:
                    counts["candidate_pairs_skipped"]+=1
                    continue
                rule_id,strength,_=rule
                dt1,dt2=_time_seconds(left[3]),_time_seconds(right[3])
                delta=abs(dt1-dt2) if dt1 is not None and dt2 is not None else None
                if kind=="sha256":
                    description="Exact recorded SHA-256 match; duplicate media content, not independent activity"
                elif kind=="media_path":
                    description="Same canonical Android media path referenced in distinct evidence records"
                elif rule_id=="message_download_url_v1":
                    description="Message and download metadata contain the same exact URL; causality not established"
                elif rule_id=="message_browser_exact_url_v1":
                    description="A message and an independently attributed browser visit recorded the exact URL within 24 hours; navigation, authorship, intent, and causality are not established"
                elif rule_id=="message_contact_exact_identifier_v1":
                    description=("Communication and contact records contain the same exact "
                                 f"{kind}; the contact record does not establish sender, "
                                 "account ownership, identity, or causality")
                else:
                    description=f"Exact normalized {kind} appears in two independently attributed applications"
                if delta is not None:
                    description+=f"; recorded times {int(delta)} seconds apart"
                    if rule_id.startswith("cross_application"):
                        strength="moderate" if delta<=3600 else "weak"
                else:
                    description+="; time proximity unknown"
                a,b=sorted((left[0],right[0]))
                fingerprint=json.dumps((a,b,rule_id,kind,value),separators=(",",":"),ensure_ascii=False)
                relationship_id=hashlib.sha256(fingerprint.encode("utf-8")).hexdigest()
                cur=con.execute("""INSERT OR IGNORE INTO relationships(
                    relationship_id,left_record_id,right_record_id,rule_id,strength,
                    explanation,shared_kind,shared_value) VALUES(?,?,?,?,?,?,?,?)""",
                    (relationship_id,a,b,rule_id,strength,description,kind,value))
                if cur.rowcount:
                    accepted+=1
                    counts["relationships"]+=1
                    counts["by_kind"][kind]=counts["by_kind"].get(kind,0)+1
                    counts["by_rule"][rule_id]=counts["by_rule"].get(rule_id,0)+1
            if counts["relationships"]>=MAX_RELATIONSHIPS:break
        if counts["relationships"]>=MAX_RELATIONSHIPS:break
    con.commit()
    return counts
