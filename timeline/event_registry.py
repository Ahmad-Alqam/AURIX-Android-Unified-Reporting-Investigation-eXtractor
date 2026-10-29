"""Strict event allowlist with provenance/time-field semantics.

No filename-family observations, generic rows, usage summaries, inferred actions,
or asset metadata are accepted. Extend only after validating source schemas.
"""
from dataclasses import dataclass
from typing import Optional, Tuple


@dataclass(frozen=True)
class EventRule:
    category: str
    event_type: str
    source_export: str
    timestamp_fields: Tuple[str, ...]
    meaning: str
    possible_overlap: bool = False


RULES = (
    EventRule("call_history", "call_log", "Call logs .tsv", ("Call Date",), "recorded_call_datetime"),
    EventRule("sms", "sms_received", "SMS Messages.tsv", ("Date",), "recorded_sms_datetime", True),
    EventRule("sms", "sms_sent", "SMS Messages.tsv", ("Date",), "recorded_sms_datetime", True),
    EventRule("sms", "message", "SMS and MMS Messages.tsv", ("Date", "Timestamp", "Message Timestamp", "Date Sent"), "recorded_message_datetime", True),
    EventRule("sms", "message", "GoogleMessages.tsv", ("Message Timestamp",), "recorded_message_datetime", True),
    EventRule("sms", "mms_message", "MMS Messages.tsv", ("Date", "Timestamp", "Message Timestamp"), "recorded_mms_datetime", True),
    EventRule("chromium", "web_visit", "Web Visits.tsv", ("Visit Timestamp",), "recorded_web_visit_datetime"),
    EventRule("chromium", "download", "Downloads.tsv", ("Start Time",), "recorded_download_start_datetime"),
    EventRule("whatsapp", "whatsapp_message", "WhatsApp - One To One Messages.tsv", ("Message Timestamp",), "recorded_whatsapp_message_datetime"),
    EventRule("whatsapp", "whatsapp_message", "WhatsApp - One To One Messages.tsv", ("Received Timestamp",), "recorded_whatsapp_receive_datetime"),
    EventRule("whatsapp", "whatsapp_group_message", "WhatsApp - Group Messages.tsv", ("Message Timestamp",), "recorded_whatsapp_group_message_datetime"),
    EventRule("telegram", "telegram_message", "Telegram - Messages.tsv", ("Timestamp",), "recorded_telegram_message_datetime"),
    EventRule("messenger", "messenger_message", "Facebook Messenger - Chats (threads_db2).tsv", ("Timestamp",), "recorded_messenger_message_datetime"),
)
RULE_BY_KEY = {(r.category, r.event_type, r.source_export.casefold(), field): r for r in RULES for field in r.timestamp_fields}


def event_rule(category: str, event_type: str, export: str, field: Optional[str]) -> Optional[EventRule]:
    if not field:
        return None
    return RULE_BY_KEY.get((category, event_type, export.casefold(), field))
