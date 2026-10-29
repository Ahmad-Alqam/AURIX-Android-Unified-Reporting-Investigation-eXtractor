"""Conservative ALEAPP TSV -> AURIX category mappings.

Explicit mappings are derived from the AURIX 2026-10-27 full ALEAPP exports.
Unmapped TSVs still produce complete 'other' observations with raw fields.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Sequence, Tuple


@dataclass(frozen=True)
class Mapping:
    category: str
    event_type: str
    record_type: str = "event"
    timestamp_fields: Tuple[str, ...] = ()
    actor_fields: Tuple[str, ...] = ()
    target_fields: Tuple[str, ...] = ()
    id_fields: Tuple[str, ...] = ()
    attribute_fields: Tuple[str, ...] = ()
    name: str = "explicit"


def m(category, event_type, *, record_type="event", time=(), actor=(), target=(), ids=(), attrs=()):
    return Mapping(category, event_type, record_type, tuple(time), tuple(actor), tuple(target), tuple(ids), tuple(attrs))


EXACT: Dict[str, Mapping] = {
    "call logs .tsv": m("call_history", "call_log", time=("Call Date",), actor=("Phone Account Address",), target=("Partner",), attrs=("Type", "Duration in Secs", "Deleted")),
    "sms messages.tsv": m("sms", "sms_message", time=("Date", "Date Sent"), actor=("Address",), ids=("MSG ID",), attrs=("Type", "Thread ID", "Read")),
    "googlemessages.tsv": m("sms", "message", time=("Message Timestamp",), actor=("Message Sender",), target=("Other Participant/Conversation Name",), ids=("Conversation ID",), attrs=("Direction", "Message Type", "Attachment Location")),
    "sms and mms messages.tsv": m("sms", "message", time=("Date", "Timestamp", "Message Timestamp", "Date Sent"), actor=("Address", "From"), target=("To",), ids=("MSG ID", "Message ID")),
    "mms messages.tsv": m("sms", "mms_message", time=("Date", "Timestamp", "Message Timestamp"), ids=("MSG ID", "Message ID")),
    "web visits.tsv": m("chromium", "web_visit", time=("Visit Timestamp",), target=("URL",), attrs=("Title", "Browser Name", "Transition Type")),
    "web history.tsv": m("chromium", "web_history", time=("Visit Timestamp", "Timestamp", "Last Visit"), target=("URL",), attrs=("Title", "Browser Name")),
    "usage stats.tsv": m("app_usage", "app_usage_event", time=("Timestamp / Last Time Active",), actor=("Package",), attrs=("Event Type", "Usage Type", "Class", "Time Active (ms)")),
    "package_info.tsv": m("installed_apps", "package_observation", record_type="observation", time=("Install Time", "Update Time"), actor=("Name",), attrs=("Install Time", "Update Time", "Installer", "Install Originator")),
    "os version.tsv": m("device_info", "system_property", record_type="observation", actor=("Property",), attrs=("Property Value",)),
    "wifi config store.tsv": m("wifi", "wifi_configuration", record_type="observation", time=("CreationTime", "ConnectChoiceTimeStamp"), target=("SSID",), attrs=("BSSID", "HiddenSSID", "HasEverConnected")),
    "wifiprofiles.tsv": m("wifi", "wifi_profile", record_type="observation", time=("LastConnectedTime", "semCreationTime", "semUpdateTime"), target=("SSID",), attrs=("SecurityMode", "LastConnectedTime")),
    "emulated storage metadata - images.tsv": m("photos", "image_metadata", record_type="observation", time=("Date Taken", "Date Added", "Key Timestamp", "Date Modified"), target=("Path",), attrs=("Latitude", "Longitude", "Date Taken", "Source DB Path", "Display Name")),
    "google photos - local media.tsv": m("photos", "photo_metadata", record_type="observation", time=("Captured Timestamp", "Timestamp"), target=("File Path", "File Name"), attrs=("Latitude", "Longitude", "Source", "Folder Name")),
    "google photos - remote media.tsv": m("photos", "photo_metadata", record_type="observation", time=("Captured Timestamp", "Timestamp"), target=("File Name", "Remote URL"), attrs=("Latitude", "Longitude", "Inferred Latitude", "Inferred Longitude", "Source")),
    "whatsapp - one to one messages.tsv": m("whatsapp", "whatsapp_message", time=("Message Timestamp", "Received Timestamp"), actor=("Sending Party JID",), target=("Other Participant WA User Name",), attrs=("Message Direction", "Message Type", "Local Path To Media")),
    "whatsapp - group messages.tsv": m("whatsapp", "whatsapp_group_message", time=("Message Timestamp", "Received Timestamp"), actor=("Sending Party JID", "Sending Party"), target=("Conversation Name",), attrs=("Message Direction", "Message Type", "Local Path To Media")),
    "telegram - messages.tsv": m("telegram", "telegram_message", time=("Timestamp",), actor=("Sender", "Sender ID"), target=("Chat",), ids=("Message ID",), attrs=("Direction", "Dialog ID", "Media File")),
    "facebook messenger - chats (threads_db2).tsv": m("messenger", "messenger_message", time=("Timestamp",), actor=("Sender ID", "Sender Name"), target=("Thread Key",), ids=("Message ID",), attrs=("Source File",)),
    "firefox - web visits.tsv": m("firefox", "web_visit", time=("Visit Timestamp", "Timestamp"), target=("URL",)),
    "firefox - web history.tsv": m("firefox", "web_history", time=("Visit Timestamp", "Timestamp", "Last Visit"), target=("URL",)),
    "firefox - cookies.tsv": m("firefox", "browser_cookie", record_type="observation", time=("Last Accessed", "Creation Time", "Timestamp")),
    "downloads.tsv": m("chromium", "download", time=("Start Time", "Timestamp", "Date"), target=("URL", "File Path", "Path")),
}

# Only classify by strong, artifact-specific filenames. Ambiguous exports
# remain 'other' rather than making incorrect forensic assertions.
PREFIXES: Tuple[Tuple[str, str, str], ...] = (
    ("whatsapp", "whatsapp", "whatsapp_artifact"),
    ("telegram", "telegram", "telegram_artifact"),
    ("facebook messenger", "messenger", "messenger_artifact"),
    ("firefox", "firefox", "firefox_artifact"),
    ("chromium", "chromium", "chromium_artifact"),
    ("chrome", "chromium", "chrome_artifact"),
    ("google photos", "photos", "photo_artifact"),
    ("emulated storage metadata - images", "photos", "image_metadata"),
    ("wifi", "wifi", "wifi_artifact"),
)

GENERIC_TIMESTAMP_FIELDS = (
    "Timestamp", "Event Timestamp", "Message Timestamp", "Visit Timestamp",
    "Call Timestamp", "Call Date", "Date", "Created", "Created At",
    "Capture Timestamp", "Captured Timestamp", "Date Taken",
    "Last Activity", "Last Modified", "Last Access", "Date Added",
    "Timestamp Modified", "Key Timestamp", "Install Time", "Update Time",
    "Time", "Start Time", "Last Seen", "Call Start Timestamp",
    "Call End Timestamp", "CreationTime", "LastConnectedTime",
)

SOURCE_ARTIFACT_HINT_FIELDS = (
    "Source File", "Source DB Path", "Originating File", "Source Database",
    "Source File Path", "Database Path", "DB Path", "Source Path",
)


def mapping_for(filename: str) -> Mapping:
    key = Path(filename).name.casefold()
    if key in EXACT:
        return EXACT[key]
    for prefix, category, event_type in PREFIXES:
        if key.startswith(prefix):
            return Mapping(category, event_type, "observation", GENERIC_TIMESTAMP_FIELDS, name="family")
    return Mapping("other", "artifact_observation", "observation", GENERIC_TIMESTAMP_FIELDS, name="generic")
