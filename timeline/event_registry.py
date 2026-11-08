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
    # Timestamp semantics are explicit: these log/database timestamps are NOT
    # assertions about a person's intent or proof of completed user actions.
    EventRule("root_access", "superuser_request_logged", "Magisk - Superuser Log.tsv",
              ("Request Time",), "recorded_superuser_request_time"),
    EventRule("device_usage", "device_usage_logged", "Samsung Digital Wellbeing.tsv",
              ("Timestamp",), "recorded_android_usage_event_time"),
    EventRule("app_usage", "app_launch_logged", "Turbo_AppUsage.tsv",
              ("App Launch Timestamp",), "recorded_app_launch_timestamp"),
    EventRule("browser_search", "search_term_last_visited", "Search Terms.tsv",
              ("Last Visit Time",), "recorded_search_term_last_visit_time", True),
    EventRule("calendar", "calendar_event_scheduled", "Calendar - Events.tsv",
              ("Event Start Timestamp",), "calendar_scheduled_start_not_user_activity", True),
    EventRule("automation", "routine_service_log_entry", "Samsung Bixby Routines - Service Log.tsv",
              ("Timestamp",), "recorded_automation_service_log_time"),
    EventRule("browser_history", "browser_visit_recorded", "Browser Data - History (Mister Skinnylegs).tsv",
              ("visit time",), "recorded_browser_visit_time_if_timezone_explicit", True),
    # A cache-backed message timestamp is an artifact observation of a
    # message, not independent proof that the local user sent/received it.
    EventRule("discord", "discord_cached_message", "Discord - Cached Messages (API cache).tsv",
              ("Timestamp",), "recorded_discord_cached_message_timestamp", True),
    EventRule("call_history", "call_log", "Call logs .tsv", ("Call Date",), "recorded_call_datetime"),
    EventRule("sms", "sms_received", "SMS Messages.tsv", ("Date",), "recorded_sms_datetime", True),
    EventRule("sms", "sms_sent", "SMS Messages.tsv", ("Date",), "recorded_sms_datetime", True),
    EventRule("sms", "message", "SMS and MMS Messages.tsv", ("Date", "Timestamp", "Message Timestamp", "Date Sent"), "recorded_message_datetime", True),
    EventRule("sms", "message", "GoogleMessages.tsv", ("Message Timestamp",), "recorded_message_datetime", True),
    EventRule("sms", "mms_message", "MMS Messages.tsv", ("Date", "Timestamp", "Message Timestamp"), "recorded_mms_datetime", True),
    EventRule("chromium", "web_visit", "Web Visits.tsv", ("Visit Timestamp",), "recorded_web_visit_datetime", True),
    EventRule("chromium", "download", "Downloads.tsv", ("Start Time",), "recorded_download_start_datetime"),
    # Message records found in the imported Android 13 ALEAPP dataset.
    # Cached/source timestamps do not establish the device owner's authorship.
    EventRule("teams", "cached_message_recorded", "Teams - Messages.tsv", ("Timestamp",), "recorded_teams_message_cache_timestamp", True),
    EventRule("google_chat", "cached_message_recorded", "Google Chat - Messages.tsv", ("Message Timestamp",), "recorded_google_chat_message_timestamp", True),
    EventRule("instagram", "direct_message_cached", "Instagram - Direct Messages.tsv", ("Timestamp",), "recorded_instagram_direct_message_timestamp", True),
    EventRule("threema", "cached_message_recorded", "Threema - Messages.tsv", ("Created",), "recorded_threema_message_timestamp", True),
    EventRule("mewe", "cached_chat_recorded", "MeWe - Chat.tsv", ("Timestamp",), "recorded_mewe_chat_timestamp", True),
    EventRule("groupme", "cached_chat_recorded", "GroupMe - Chat Information.tsv", ("Message Time",), "recorded_groupme_chat_timestamp", True),
    EventRule("email", "cached_email_message", "Gmail - App Emails.tsv", ("Timestamp",), "recorded_gmail_cached_message_timestamp", True),
    EventRule("call_history", "dialer_call_logged", "Google Dialer Annotated Call Log.tsv", ("Timestamp",), "recorded_dialer_call_timestamp", True),
    EventRule("device_usage", "device_usage_logged", "Digital Wellbeing - Events.tsv", ("Timestamp",), "recorded_android_usage_event_time", True),
    EventRule("bluetooth", "device_scan_recorded", "AirGuard AirTag Scans.tsv", ("Start Scan Timestamp",), "recorded_airguard_scan_start_time"),
    EventRule("location", "gps_sample_recorded", "Fitbit - Exercise GPS.tsv", ("Timestamp",), "recorded_fitbit_gps_sample_timestamp"),
    EventRule("media", "media_indexed", "Emulated Storage Metadata - Videos.tsv", ("Date Added",), "recorded_video_media_index_added_datetime", True),
    EventRule("gettr", "cached_message_recorded", "GETTR - Messages.tsv", ("Message Timestamp",), "recorded_gettr_message_timestamp", True),
    EventRule("google_voice", "cached_message_recorded", "Google Voice - Messages.tsv", ("Timestamp",), "recorded_google_voice_message_if_timezone_explicit", True),
    EventRule("call_history", "google_voice_call_recorded", "Google Voice - Calls.tsv", ("Timestamp",), "recorded_google_voice_call_if_timezone_explicit", True),
    EventRule("imo", "cached_message_recorded", "IMO - Messages.tsv", ("Timestamp",), "recorded_imo_message_timestamp", True),
    EventRule("instagram", "direct_call_recorded", "Instagram - Direct Call Events.tsv", ("Timestamp",), "recorded_instagram_call_metadata_timestamp", True),
    EventRule("kik", "cached_message_recorded", "Kik Messages.tsv", ("Timestamp",), "recorded_kik_message_timestamp", True),
    EventRule("line", "cached_message_recorded", "Line - Messages.tsv", ("Start Time",), "recorded_line_message_timestamp", True),
    EventRule("line", "call_recorded", "Line - Call Logs.tsv", ("Start Time",), "recorded_line_call_start_timestamp", True),
    EventRule("email", "cached_email_message", "ProtonMail - Messages.tsv", ("Message Timestamp",), "recorded_protonmail_message_timestamp", True),
    EventRule("teams", "call_recorded", "Teams - Call Log.tsv", ("Connect Time",), "recorded_teams_call_connect_timestamp", True),
    EventRule("tiktok", "cached_message_recorded", "TikTok - Messages.tsv", ("Timestamp",), "recorded_tiktok_message_timestamp", True),
    EventRule("viber", "call_recorded", "Viber - Call Logs.tsv", ("Call Start Time",), "recorded_viber_call_start_timestamp", True),
    EventRule("viber", "cached_message_recorded", "Viber - Messages.tsv", ("Message Date",), "recorded_viber_message_timestamp", True),
    EventRule("wire", "cached_message_recorded", "Wire Messages.tsv", ("Date / Time Sent",), "recorded_wire_message_timestamp_not_placeholder", True),
    # These events describe timestamps stored in media/database metadata,
    # not user actions, file provenance, or proof that media bytes exist.
    EventRule("photos", "media_indexed", "Emulated Storage Metadata - Images.tsv", ("Date Added",), "recorded_media_index_added_datetime", True),
    EventRule("audio", "media_indexed", "Emulated Storage Metadata - Audio.tsv", ("Date Added",), "recorded_media_index_added_datetime", True),
    EventRule("media", "media_indexed", "Samsung Media Provider - Files.tsv", ("Date Added",), "recorded_media_index_added_datetime", True),
    EventRule("downloads", "download_indexed", "Emulated Storage Metadata - Downloads.tsv", ("Date Added",), "recorded_download_index_added_datetime", True),
    EventRule("snapchat_media", "chat_media_record_created", "Snapchat - Chat Media.tsv", ("Creation Timestamp",), "recorded_chat_media_metadata_creation_datetime"),
    EventRule("snapchat_media", "snap_media_record_created", "Snapchat - Snap Media.tsv", ("Create Time",), "recorded_snap_media_metadata_creation_datetime"),
    EventRule("snapchat", "snapchat_message_record_created", "Snapchat - Messages (arroyo.db).tsv", ("Creation Timestamp",), "recorded_snapchat_message_creation_datetime"),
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
