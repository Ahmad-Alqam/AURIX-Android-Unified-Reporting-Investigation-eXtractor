"""Derived, conservative export-aware classification for investigator-facing indexes.

Original ALEAPP/normalization records stay immutable. An export name establishes
which parser produced a record, not necessarily the originating user/app.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Classification:
    application: str
    category: str
    event_type: str
    investigator_event: bool = False


# Specific before generic. These are parser/export identities, not claims about
# the source of each byte, device owner, sender, or application action.
_APP_PREFIXES = (
    ("threema", "Threema"), ("tiktok", "TikTok"), ("mega.tsv", "MEGA"),
    ("mega -", "MEGA"), ("viber", "Viber"), ("wire messages", "Wire"),
    ("mewe", "MeWe"), ("imo -", "IMO"), ("google voice", "Google Voice"),
    ("burner", "Burner"), ("signal", "Signal"), ("discord", "Discord"),
    ("snapchat", "Snapchat"), ("whatsapp", "WhatsApp"),
    ("telegram", "Telegram"), ("instagram", "Instagram"),
    ("facebook messenger", "Messenger"), ("messenger", "Messenger"),
    ("firefox", "Firefox"), ("chrome", "Chrome"),
    ("google photos", "Google Photos"), ("fitbit", "Fitbit"),
    ("airguard", "AirGuard"), ("gboard", "Gboard"),
    ("digital wellbeing", "Android Digital Wellbeing"),
    ("netstats.tsv", "Android Network Statistics"),
    ("battery_usage", "Android Battery Statistics"),
    ("fcm dump", "Firebase Cloud Messaging Cache"),
    ("usage stats", "Android Usage Statistics"),
    ("image manager cache", "Android Media Cache"),
    ("runtimeperms", "Android Permissions"),
    ("app ops", "Android Permissions"),
    ("permissions.tsv", "Android Permissions"),
    ("discretenative", "Android Permissions"),
    ("turbo_appusage", "Android App Usage Statistics"),
    ("turbo - phone battery", "Android Battery Statistics"),
    ("network action predictor", "Android Network Predictions"),
    ("files by google", "Files by Google"),
)

_COMM_APPS = frozenset({
    "Threema", "TikTok", "MEGA", "Viber", "Wire", "MeWe", "IMO",
    "Google Voice", "Burner", "Signal", "Discord", "Snapchat", "WhatsApp",
    "Telegram", "Instagram", "Messenger",
})


def _direction(raw: dict) -> str:
    value = str(raw.get("Direction") or raw.get("Message Direction") or "").strip().lower()
    if value in {"sent", "outgoing", "outbound", "tx", "send"}:
        return "sent"
    if value in {"received", "incoming", "inbound", "rx", "receive"}:
        return "received"
    return "observed"


def classify(source_export: str, original_category: str, original_event: str,
             raw: dict | None, old_application: str, *, timestamp_status: str = "missing") -> Classification:
    """Derive app and event types; refuse to infer deletion from sentence content."""
    raw = raw if isinstance(raw, dict) else {}
    name = source_export.strip().casefold()
    app = old_application
    for prefix, identified in _APP_PREFIXES:
        if name.startswith(prefix):
            app = identified
            break

    category = original_category or "unknown"
    event = original_event or "artifact_observation"
    eligible = False

    # Discord HTTP API cache contains actual timestamped message payloads as well
    # as routine API responses. Only a parsed message entry with a stable message
    # ID gets a focused timeline event. Do NOT infer that the device sent/read it.
    if name == "discord - cached messages (api cache).tsv":
        message_id = str(raw.get("Message ID") or "").strip()
        category = "communications" if message_id else "discord_cache"
        event = "discord_cached_message_record" if message_id else "discord_cache_metadata"
        eligible = bool(message_id)
    elif app in _COMM_APPS and ("message" in name or name == "mega.tsv" or "chat" in name):
        # Restrict derived message typing to communication-bearing exports.
        kind = str(raw.get("Content Type") or raw.get("Message Type") or "").strip().casefold()
        content = str(raw.get("Text / Filename / Address") or raw.get("Message Text") or
                      raw.get("Message Content") or raw.get("Message") or "").strip()
        direction = _direction(raw)
        if kind == "call" or ("call" in kind and "recall" not in kind):
            category = "communications"
            event = "call_record_" + direction
            eligible = True
        elif kind in {"image", "photo", "video", "audio", "file", "attachment"}:
            category = "communications"
            event = "media_message_" + direction
            eligible = True
        elif (kind in {"text", "chat", "message", "text message"} or content or
              name.endswith("messages.tsv") or "messages (" in name):
            category = "communications"
            event = "message_" + direction
            eligible = True
        # Note: explicit deletion status should be a separate parsed artifact;
        # a sentence such as "I deleted it" is still only a text message.
    elif app == "Android Network Statistics":
        category, event = "system_telemetry", "network_usage_observation"
    elif app == "Android Battery Statistics":
        category, event = "system_telemetry", "battery_observation"
    elif app == "Firebase Cloud Messaging Cache":
        category, event = "system_telemetry", "push_cache_observation"
    elif app in {"Android Usage Statistics", "Android App Usage Statistics", "Android Digital Wellbeing"}:
        category, event = "device_usage", "app_usage_observation"
    elif app in {"Android Permissions", "Android Network Predictions"}:
        category, event = "system_telemetry", "system_configuration_observation"
    elif app == "Android Media Cache":
        category, event = "media_cache", "media_cache_observation"
    elif app == "Fitbit" and "exercise gps" in name:
        category, event = "location_metadata", "gps_observation"
    elif app == "Fitbit":
        category, event = "health_metadata", "activity_observation"
    elif app == "AirGuard":
        category, event = "device_tracking_metadata", "tracking_observation"

    if timestamp_status != "parsed_utc":
        eligible = False
    return Classification(app, category, event, eligible)


# The focused timeline is intentionally narrower than the upstream timeline.
# Old raw timeline membership is evidence of upstream inclusion, NOT a guarantee
# that an event is informative for an investigator's default chronological view.
# All excluded observations remain available in original/comprehensive views.
_FOCUSED_ORIGINAL_EVENTS = frozenset({
    "sms_message", "mms_message", "message", "call_log",
    "web_visit", "web_history", "download", "download_indexed",
    "media_indexed", "chat_media_record_created", "snap_media_record_created",
    "snapchat_message_record_created", "whatsapp_message", "whatsapp_group_message",
    "telegram_message", "messenger_message", "wifi_connection",
})
_TELEMETRY_APPLICATIONS = frozenset({
    "Magisk / System", "Android Network Statistics", "Android Battery Statistics",
    "Android Permissions", "Android System", "Android Usage Statistics",
    "Android App Usage Statistics", "Android Digital Wellbeing",
    "Android Network Predictions", "Firebase Cloud Messaging Cache",
    "Android Media Cache", "Samsung / Android",
})


def investigator_timeline_decision(identity: Classification, *, in_original: bool,
                                   source_export: str, original_category: str,
                                   record_type: str, timestamp_status: str,
                                   timestamp_utc: str | None) -> tuple[bool, str]:
    """Select high-signal chronology without losing source records.

    The trusted upstream timeline is a source *input*, not the definition of
    investigator relevance. No inference of criminality, deletion, intent, or
    interaction is made from cache/system metadata.
    """
    if timestamp_status != "parsed_utc" or not timestamp_utc:
        return False, "timestamp_unavailable"
    if identity.application in _TELEMETRY_APPLICATIONS or original_category == "root_access":
        return False, "system_telemetry"
    name = source_export.casefold()
    # The special case is only for decoded Discord message entries with a
    # message ID. The timestamp is the stored MESSAGE timestamp, not proof of
    # a local send/receive/read. Ordinary API responses remain excluded.
    if (identity.application == "Discord" and
        source_export.strip().casefold() == "discord - cached messages (api cache).tsv" and
        identity.event_type == "discord_cached_message_record" and
        identity.investigator_event):
        return True, "discord_cached_message_artifact"
    # Browser caches, cookies, thumbnails, and technical session stores are
    # useful forensic artifacts but are not established browsing actions.
    if any(term in name for term in ("cache", "cookies", "session storage", "local storage")):
        return False, "technical_cache"
    if identity.investigator_event:
        return True, "derived_communication"
    if in_original and record_type == "event" and identity.event_type in _FOCUSED_ORIGINAL_EVENTS:
        return True, "upstream_semantic_event"
    if in_original:
        return False, "upstream_event_not_focus_relevant"
    return False, "not_selected"


_HIGH_SIGNAL_EVENTS = frozenset({
    "sms_message", "mms_message", "message", "call_log",
    "download", "download_indexed", "media_indexed",
    "chat_media_record_created", "snap_media_record_created",
    "snapchat_message_record_created", "whatsapp_message", "whatsapp_group_message",
    "telegram_message", "messenger_message", "discord_cached_message_record",
})


def timeline_priority(*, event_type: str, selected: bool) -> str:
    """High: communications/media/downloads; medium: navigation/other actions.

    This prioritizes evidence type, not perceived suspiciousness. Source
    artifacts remain fully available regardless of classification.
    """
    if not selected:
        return "not_applicable"
    if (event_type in _HIGH_SIGNAL_EVENTS or
        event_type.startswith(("message_", "media_message_", "call_record_"))):
        return "high"
    return "medium"


def event_key(*, application: str, category: str, event_type: str,
              source_export: str, timestamp_utc: str, raw_data: dict | None,
              actor: str | None, target: str | None) -> str:
    """Fingerprint derived event identity, excluding duplicate filesystem copies.

    Conservative: group records only when export, normalized event fields,
    exact timestamp and raw parser fields all match; do not group across apps.
    """
    fields = {
        "app":application, "category":category,"type":event_type,
        "export":source_export,"timestamp":timestamp_utc,
        "actor":actor,"target":target,
        "raw":raw_data if isinstance(raw_data,dict) else {},
    }
    return hashlib.sha256(json.dumps(fields,sort_keys=True,ensure_ascii=False,
                                      separators=(",",":"),default=str).encode("utf-8")).hexdigest()


def image_label_conflicts(data:dict) -> list[tuple[str,str]]:
    """Spot contradictions in saved AI text, without changing source predictions.

    This is a quality flag, not a fresh image model or definitive visual review.
    """
    pred = data.get("prediction") or {}
    if not isinstance(pred,dict):
        return []
    notes = str(pred.get("notes") or "")
    issues=[]
    for detection in pred.get("detections") or []:
        if not isinstance(detection,dict):
            continue
        label=str(detection.get("category") or detection.get("label") or "").casefold()
        reasoning = (str(detection.get("why") or "") + " " + notes).casefold()
        if label in {"rifle","handgun","firearm_generic"} and re.search(r"\bcrossbows?\b",reasoning):
            issues.append((label,"firearm_label_conflicts_with_crossbow_description"))
    return issues
