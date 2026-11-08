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
    # Explicit schemas confirmed against ALEAPP v2026.4.3 exports.
    # A superuser log documents a request and stored outcome, not proof that a
    # person consciously issued the command. Repeated rows are retained.
    "magisk - superuser log.tsv": m(
        "root_access", "superuser_request_logged", time=("Request Time",),
        actor=("Package Name", "App Name"), target=("Command",), ids=("Log ID",),
        attrs=("App Name", "Package Name", "Command", "Action (as stored)",
               "From UID", "To UID", "From PID", "Target (as stored)", "Context", "GIDs", "Log ID")),
    # These ALEAPP browser-history timestamps have no UTC offset in the tested
    # dataset. Keep them as local-time observations and never invent a timezone.
    "browser data - history (mister skinnylegs).tsv": m(
        "browser_history", "browser_visit_recorded", time=("visit time",),
        target=("url",), ids=("record location",),
        attrs=("Profile Path", "title", "url", "transition core", "transition qualifiers",
               "parent record id", "visit duration")),
    "browser data - google searches (mister skinnylegs).tsv": m(
        "browser_search", "google_search_recorded", record_type="observation",
        time=("timestamp",), target=("search term",),
        attrs=("Profile Path", "source", "location", "domain", "search term", "ei session start timestamp")),
    "samsung digital wellbeing.tsv": m(
        "device_usage", "device_usage_logged", time=("Timestamp",),
        actor=("Package Name",), ids=("Event ID",),
        attrs=("Event ID", "Event Type", "Event Type Description", "Package Name")),
    "turbo_appusage.tsv": m(
        "app_usage", "app_launch_logged", time=("App Launch Timestamp",), actor=("App Name",),
        attrs=("App Name",)),
    "search terms.tsv": m(
        "browser_search", "search_term_last_visited", time=("Last Visit Time",),
        target=("URL", "Search Term"), attrs=("Search Term", "URL", "Title", "Visit Count", "Browser Name")),
    # The keyword-search table often overlaps with Search Terms; deliberately
    # retain as an observation to avoid counting duplicate searches as actions.
    "keyword search terms.tsv": m(
        "browser_search", "keyword_search_term_observed", record_type="observation",
        time=("Last Visit Time",), target=("URL", "Term"),
        attrs=("Term", "URL", "Browser Name")),
    "calendar - events.tsv": m(
        "calendar", "calendar_event_scheduled", time=("Event Start Timestamp",),
        actor=("Organizer",), target=("Title",), ids=("Sync ID",),
        attrs=("Title", "Event End Timestamp", "Event Timezone", "Description", "Event Location",
               "Calendar Display Name", "All Day Event", "Has Alarm")),
    "calendar - calendars.tsv": m("calendar", "calendar_definition", record_type="observation"),
    "samsung bixby routines - service log.tsv": m(
        "automation", "routine_service_log_entry", time=("Timestamp",),
        actor=("Linked Routine Name",), ids=("Routine ID (raw)",),
        attrs=("Routine ID (raw)", "Linked Routine Name", "Is Running", "Service Status (as stored)", "Log Message")),
    "samsung honeyboard - clipboard (live entries).tsv": m(
        "clipboard", "clipboard_entry_observed", record_type="observation",
        time=("Timestamp (UTC)",), actor=("Source App",), ids=("ID",),
        attrs=("Type", "Source App", "User ID", "DB Schema", "URI")),
    "permissions.tsv": m("permissions", "permission_definition", record_type="observation",
                           actor=("Package",), target=("Name",), attrs=("Protection",)),
    "permission trees.tsv": m("permissions", "permission_tree_observation", record_type="observation"),
    "installedappslibrary.tsv": m("installed_apps", "app_library_entry", record_type="observation",
                                   time=("Purchase Time",), target=("Doc ID",), attrs=("User", "Account", "Doc ID")),
    "installedappsvending.tsv": m("installed_apps", "app_store_entry", record_type="observation",
                                   time=("First Download", "Last Updated"), target=("Package Name",),
                                   attrs=("Title", "Install Reason", "Last Updated", "Auto Update?")),
    "installedappsgass.tsv": m("installed_apps", "app_inventory_observation", record_type="observation"),
    "app updates (frosting.db).tsv": m("installed_apps", "app_update_metadata", record_type="observation",
                                        time=("Last Updated Timestamp",), target=("App Package Name",),
                                        attrs=("APK Path",)),
    "contacts.tsv": m("contacts", "contact_observation", record_type="observation",
                       actor=("Display Name",), attrs=("Mimetype", "Source File")),
    "icing contacts.tsv": m("contacts", "contact_observation", record_type="observation",
                             time=("Last Updated",), actor=("Display Name",), ids=("Contact ID",)),
    "icing contact methods.tsv": m("contacts", "contact_method_observation", record_type="observation"),
    "cookies.tsv": m("browser", "browser_cookie", record_type="observation",
                      time=("Last Access Date",), target=("Host",), attrs=("Browser Name", "Created Date", "Expiration Date")),
    "walstrings.tsv": m("database_recovery", "wal_string_observation", record_type="observation",
                        target=("Location",), attrs=("Report",)),
    "snapchat - friends.tsv": m("snapchat", "friend_entry_observed", record_type="observation",
                                time=("Added Timestamp",), actor=("Username",), ids=("User ID",),
                                attrs=("Display Name", "Friend Link Type (as stored)")),
    "snapchat - core preferences.tsv": m("snapchat", "preference_observation", record_type="observation"),
    "instagram - time in app.tsv": m("app_usage", "app_session_metadata", record_type="observation",
                                     time=("Start Time",), actor=("User ID",), attrs=("End Time", "Sequence Number")),
    "facebook - time in app.tsv": m("app_usage", "app_session_metadata", record_type="observation"),
    # ALEAPP Discord API-cache message export. This proves a message was
    # represented in the cache, NOT that it was sent/received by this device.
    "discord - cached messages (api cache).tsv": m(
        "discord", "discord_cached_message", time=("Timestamp",),
        actor=("Username", "Sender ID"), target=("Channel ID",),
        ids=("Message ID",),
        attrs=("Message ID", "Channel ID", "Sender ID", "Direction", "Edited Timestamp",
               "Attachment", "Attachment Filenames", "Attachment URLs", "Reply To Message ID",
               "Message Type (as stored)", "Source File")),
    # Cache-request entries are NOT message events. Preserve them as observations.
    "discord - api cache entries.tsv": m(
        "discord_cache", "discord_api_cache_entry", record_type="observation",
        ids=("Entry Key",), target=("URL",),
        attrs=("Sent", "Received", "URL", "Status Line (as stored)",
               "Content Type", "Media", "Journal State (as stored)", "Source File")),
    "call logs .tsv": m("call_history", "call_log", time=("Call Date",), actor=("Phone Account Address",), target=("Partner",), attrs=("Type", "Duration in Secs", "Deleted")),
    "sms messages.tsv": m("sms", "sms_message", time=("Date", "Date Sent"), actor=("Address",), ids=("MSG ID",), attrs=("Type", "Thread ID", "Read")),
    "googlemessages.tsv": m("sms", "message", time=("Message Timestamp",), actor=("Message Sender",), target=("Other Participant/Conversation Name",), ids=("Conversation ID",), attrs=("Direction", "Message Type", "Attachment Location")),
    "sms and mms messages.tsv": m("sms", "message", time=("Date", "Timestamp", "Message Timestamp", "Date Sent"), actor=("Address", "From"), target=("To",), ids=("MSG ID", "Message ID")),
    "mms messages.tsv": m("sms", "mms_message", time=("Date", "Timestamp", "Message Timestamp"), ids=("MSG ID", "Message ID")),
    "web visits.tsv": m("chromium", "web_visit", time=("Visit Timestamp",), target=("URL",), attrs=("Title", "Browser Name", "Transition Type")),
    "web history.tsv": m("chromium", "web_history", time=("Visit Timestamp", "Timestamp", "Last Visit"), target=("URL",), attrs=("Title", "Browser Name")),
    "usage stats.tsv": m("app_usage", "app_usage_event", record_type="observation", time=("Timestamp / Last Time Active",), actor=("Package",), attrs=("Event Type", "Usage Type", "Class", "Time Active (ms)")),
    "package_info.tsv": m("installed_apps", "package_observation", record_type="observation", time=("Install Time", "Update Time"), actor=("Name",), attrs=("Install Time", "Update Time", "Installer", "Install Originator")),
    "os version.tsv": m("device_info", "system_property", record_type="observation", actor=("Property",), attrs=("Property Value",)),
    "wifi config store.tsv": m("wifi", "wifi_configuration", record_type="observation", time=("CreationTime", "ConnectChoiceTimeStamp"), target=("SSID",), attrs=("BSSID", "HiddenSSID", "HasEverConnected")),
    "wifiprofiles.tsv": m("wifi", "wifi_profile", record_type="observation", time=("LastConnectedTime", "semCreationTime", "semUpdateTime"), target=("SSID",), attrs=("SecurityMode", "LastConnectedTime")),
    # MediaStore metadata, NOT proof that bytes were recovered or that a user
    # performed a download. Date Added is the index's timestamp, not capture time.
    "emulated storage metadata - images.tsv": m(
        "photos", "media_indexed", time=("Date Added", "Date Taken", "Key Timestamp", "Date Modified"),
        actor=("Owner Package Name",), target=("Path",),
        attrs=("Path", "Display Name", "MIME Type", "Size", "Latitude", "Longitude", "Date Taken",
               "Date Added", "Date Modified", "Owner Package Name", "Bucket Display Name", "Relative Path",
               "Source DB Path", "Is Downloaded?", "Is Trashed?")),
    "emulated storage metadata - audio.tsv": m(
        "audio", "media_indexed", time=("Date Added", "Key Timestamp", "Date Modified"),
        actor=("Owner Package Name",), target=("Path",),
        attrs=("Path", "Display Name", "Size", "Date Taken", "Date Added", "Date Modified",
               "Owner Package Name", "Relative Path", "Source DB Path")),
    "emulated storage metadata - downloads.tsv": m(
        "downloads", "download_indexed", time=("Date Added", "Key Timestamp", "Date Modified"),
        actor=("Owner Package Name",), target=("Path",),
        attrs=("Path", "Display Name", "Size", "Owner Package Name", "Download URI", "Referer URI",
               "Date Added", "Date Modified", "Relative Path", "Source DB Path", "Is Downloaded?")),
    # This export includes directories and non-media files: do not label all as images.
    "emulated storage metadata - files.tsv": m(
        "filesystem", "storage_entry_observation", record_type="observation",
        time=("Key Timestamp", "Date Added", "Date Modified"), target=("Path",),
        attrs=("Path", "Display Name", "Size", "Owner Package Name", "Relative Path", "Source DB Path")),
    "samsung media provider - files.tsv": m(
        "media", "media_indexed", time=("Date Added", "Date Taken", "Date Modified"),
        actor=("Owner Package",), target=("Path",),
        attrs=("Path", "Display Name", "MIME Type", "Size", "Latitude", "Longitude",
               "Date Taken", "Date Added", "Date Modified", "Owner Package", "Captured URL",
               "Captured App", "Is Favorite", "Is Hide", "Is Trashed", "Deleted", "Source DB Path")),
    "snapchat - chat media.tsv": m(
        "snapchat_media", "chat_media_record_created", time=("Creation Timestamp",),
        target=("Conversation ID",), ids=("Client Message ID",),
        attrs=("Media", "Media Type", "Conversation ID", "Client Message ID", "File Size (bytes)",
               "On Disk", "Deleted Timestamp", "Cache Key", "External Key")),
    "snapchat - snap media.tsv": m(
        "snapchat_media", "snap_media_record_created", time=("Create Time",),
        target=("Media ID",), ids=("ID",),
        attrs=("Media ID", "Format", "Width", "Height", "Size", "Has Location Info", "Latitude",
               "Longitude", "Memories Entry ID", "Time Zone ID", "Snap User Agent", "Thumbnail Info")),
    "snapchat - messages (arroyo.db).tsv": m(
        "snapchat", "snapchat_message_record_created", time=("Creation Timestamp",),
        actor=("Sender Username",), target=("Conversation ID",), ids=("Client Message ID",),
        attrs=("Message Direction", "Record Origin", "Content Type (as stored)", "Media",
               "Is Saved", "Is Viewed By User", "Created On Device", "Remote Media Count",
               "Recovery Method", "Recovery Location")),
    "snapchat - conversations (arroyo.db).tsv": m(
        "snapchat", "snapchat_conversation_observation", record_type="observation",
        time=("Last Updated Timestamp", "Creation Timestamp"), target=("Conversation ID",),
        attrs=("Conversation Title", "Conversation Type (as stored)", "Message Count", "Record Origin",
               "Tombstoned", "Recovery Method", "Recovery Location")),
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

# Observation mappings validated against the physical-phone ALEAPP TSV headers.
# They identify the stored artifact type, NOT a user action or new message.
# Explicit time columns are retained but timezone-naive values remain uncertain.
EXACT.update({
    "browser data - chatgpt chat information (mister skinnylegs).tsv": m(
        "browser_chat", "chat_session_metadata", record_type="observation",
        time=("Chat Updated Time", "Chat Created Time", "History Timestamp"),
        target=("Original URL",), ids=("ID",), attrs=("Title", "Source", "Profile Path")),
    "browser data - deepseek chat session information (mister skinnylegs).tsv": m(
        "browser_chat", "chat_session_metadata", record_type="observation",
        time=("Chat Updated Time", "Chat Created Time", "History Timestamp"),
        target=("Orginal URL",), ids=("ID",), attrs=("Title", "Source", "Profile Path")),
    "browser data - google drive files and folders (mister skinnylegs).tsv": m(
        "cloud_storage", "drive_item_metadata", record_type="observation",
        time=("timestamp",), target=("name",), ids=("id",), attrs=("type", "url", "Profile Path")),
    "browser data - o365-sharepoint user activity (mister skinnylegs).tsv": m(
        "office_activity", "sharepoint_history_observation", record_type="observation",
        time=("timestamp",), target=("filename",), ids=("history_id",),
        attrs=("event type", "site host", "source")),
    "build.tsv": m("device_info", "build_property", record_type="observation", actor=("Key",)),
    "chrome autofill - profiles.tsv": m("chromium", "autofill_profile_metadata", record_type="observation",
        time=("Date Last Used", "Date Modified"), ids=("GUID",), attrs=("Browser Name", "Use Count")),
    "cmh scene tags.tsv": m("photos", "photo_scene_tag", record_type="observation",
        time=("Date Added", "Date Taken"), target=("File Path",), attrs=("Tag", "Tag Type", "Scene Score (as stored)")),
    "cmh.tsv": m("photos", "photo_index_observation", record_type="observation",
        time=("Timestamp",), target=("URI",), attrs=("Title", "Date Added", "Date Modified")),
    "gmailactive.tsv": m("accounts", "gmail_active_account_observation", record_type="observation"),
    "google account history.tsv": m("accounts", "google_account_change_metadata", record_type="observation",
        attrs=("Change Type", "Event Index")),
    "google play movies & tv - signed-in accounts.tsv": m("accounts", "streaming_account_observation", record_type="observation"),
    "google play searches.tsv": m("app_search", "store_search_observation", record_type="observation",
        time=("Timestamp",), target=("Query",), attrs=("Display",)),
    "magisk - configuration.tsv": m("root_access", "root_config_observation", record_type="observation",
        actor=("Setting",), attrs=("Store", "Stored Type")),
    "my files - home items.tsv": m("filesystem", "file_manager_home_item", record_type="observation",
        target=("Name",), attrs=("Item Type (as stored)", "Is Active", "Is Visible")),
    "netflix account and device.tsv": m("accounts", "netflix_device_observation", record_type="observation",
        time=("Netflix Device Time", "Last Contact With Netflix"), attrs=("Device Category", "Current Country Code")),
    "netflix preferences.tsv": m("settings", "netflix_preference_observation", record_type="observation",
        actor=("Preference Key",)),
    "odlh semantic segments.tsv": m("device_usage", "derived_semantic_segment", record_type="observation",
        time=("Start Time",), ids=("Segment ID",), attrs=("Segment Type", "End Time", "Is Finalized")),
    "outlook - installation.tsv": m("installed_apps", "outlook_install_metadata", record_type="observation",
        ids=("Install ID",), attrs=("Initial Version Name", "Last Run Version Name")),
    "outlook - settings.tsv": m("settings", "outlook_setting_observation", record_type="observation",
        time=("Resolved Timestamp",), actor=("Setting",), attrs=("Type",)),
    "pinterest - account.tsv": m("accounts", "pinterest_account_observation", record_type="observation",
        ids=("Account ID",), attrs=("Username", "Is Private Profile")),
    "pinterest - app state.tsv": m("settings", "pinterest_app_state", record_type="observation",
        time=("Timestamp",), actor=("Preference Key",)),
    "pinterest - cached videos.tsv": m("social_media", "pinterest_cached_video", record_type="observation",
        time=("Received", "Requested"), target=("Media URL",), attrs=("Content Type (as stored)",)),
    "pinterest - stored accounts.tsv": m("accounts", "pinterest_stored_account", record_type="observation",
        ids=("Account ID",), attrs=("Username", "Is Partner")),
    "psettings.tsv": m("settings", "app_setting_observation", record_type="observation", actor=("Name",)),
    "samsung badge provider.tsv": m("device_info", "notification_badge_metadata", record_type="observation",
        actor=("Package",), attrs=("Badge Count", "Class")),
    "samsung bixby routines - app preferences.tsv": m("automation", "routine_preference", record_type="observation",
        time=("Converted Timestamp",), actor=("Key",)),
    "samsung bixby routines - routine actions.tsv": m("automation", "routine_action_definition", record_type="observation",
        time=("Timestamp",), actor=("Routine Name",), ids=("Routine ID",), attrs=("Action Tag",)),
    "samsung bixby routines - routine conditions.tsv": m("automation", "routine_condition_definition", record_type="observation",
        time=("Timestamp",), actor=("Routine Name",), ids=("Routine ID",), attrs=("Condition Tag",)),
    "samsung bixby routines - user routines.tsv": m("automation", "user_routine_definition", record_type="observation",
        time=("Toggle Time",), actor=("Name",), ids=("Routine ID",)),
    "sdhms config reload history.tsv": m("device_info", "config_reload_observation", record_type="observation",
        time=("Config Reload Time",), target=("Config Key",), attrs=("Config Reload Reason", "Config Version")),
    "siminfo.tsv": m("telephony", "sim_metadata", record_type="observation",
        actor=("Carrier Name",), attrs=("ISO Code", "Carrier ID", "User ID")),
    "snapchat - core user store.tsv": m("snapchat", "user_store_observation", record_type="observation",
        ids=("Row ID",), attrs=("Group", "Store", "Value Column")),
    "snapchat - identity persistent store.tsv": m("snapchat", "identity_store_observation", record_type="observation",
        actor=("Key",)),
    "snapchat - login signup store.tsv": m("snapchat", "login_signup_store_observation", record_type="observation",
        actor=("Key",)),
    "snapchat - memories.tsv": m("snapchat_media", "snapchat_memory_metadata", record_type="observation",
        time=("Timestamp",), ids=("Memory ID",), attrs=("Is Private", "Media Format")),
    "snapchat - user session store.tsv": m("snapchat", "user_session_store_observation", record_type="observation",
        actor=("Key",)),
    "telecom phone accounts.tsv": m("telephony", "telecom_account_metadata", record_type="observation",
        ids=("Account ID",), attrs=("Enabled", "Component", "Capabilities (as stored)")),
    "telegram - save to gallery settings.tsv": m("telegram", "save_to_gallery_preference", record_type="observation",
        target=("Chat Category",), attrs=("Save Photos", "Save Videos")),
    "ulr user prefs.tsv": m("settings", "user_preference_observation", record_type="observation",
        actor=("Name",)),
    "whatsapp - user profile.tsv": m("whatsapp", "profile_metadata", record_type="observation",
        actor=("Name",), attrs=("Version", "User Status")),
})

# Independently verified ALEAPP TSV headers from the imported Android 13 dataset.
# Message and activity entries are cache/database observations, not proof that
# the device owner personally sent them. Timezone-free rows stay unplaced.
EXACT.update({
    "teams - messages.tsv": m("teams", "cached_message_recorded", time=("Timestamp",),
        actor=("User Display Name",), target=("Conversation ID",), ids=("Message ID",),
        attrs=("Topic Name", "Delete Time", "Conversation ID")),
    "google chat - messages.tsv": m("google_chat", "cached_message_recorded", time=("Message Timestamp",),
        actor=("Sender",), target=("Group ID", "Group Name"),
        attrs=("Direction", "Group Name", "Filename", "File Type", "Source File")),
    "instagram - direct messages.tsv": m("instagram", "direct_message_cached", time=("Timestamp",),
        actor=("Sender Username",), target=("Thread ID",), ids=("Item ID",),
        attrs=("Direction", "Thread", "Media Taken At", "Item Type (as stored)", "Content Type (as stored)")),
    "threema - messages.tsv": m("threema", "cached_message_recorded", time=("Created",),
        actor=("Contact",), target=("Contact",),
        attrs=("Direction", "Content Type", "MIME Type", "State", "Delivered", "Read At")),
    "mewe - chat.tsv": m("mewe", "cached_chat_recorded", time=("Timestamp",),
        actor=("User Name",), target=("Thread Id",),
        attrs=("Message Direction", "Group Id", "Chat Type", "Message Type", "Deleted")),
    "groupme - chat information.tsv": m("groupme", "cached_chat_recorded", time=("Message Time",),
        actor=("Message Sender",), target=("Group Name",),
        attrs=("Message Sender Type", "Is System Message", "Message Deletion Time")),
    "google dialer annotated call log.tsv": m("call_history", "dialer_call_logged", time=("Timestamp",),
        actor=("Formatted Number",), target=("Raw Number",),
        attrs=("Call Type", "Duration (Seconds)", "Presentation", "Is Voicemail Call")),
    "digital wellbeing - events.tsv": m("device_usage", "device_usage_logged", time=("Timestamp",),
        actor=("Package Name",), attrs=("Event Type",)),
    "airguard airtag scans.tsv": m("bluetooth", "device_scan_recorded", time=("Start Scan Timestamp",),
        target=("Scan Mode",), attrs=("End Scan Timestamp", "Devices Found", "Manual Scan?", "Duration (Seconds)")),
    "fitbit - exercise gps.tsv": m("location", "gps_sample_recorded", time=("Timestamp",),
        target=("Session ID",), ids=("Session ID",),
        attrs=("Label", "Accuracy", "Altitude", "Speed", "Pace", "Source File")),
    "gmail - app emails.tsv": m("email", "cached_email_message", time=("Timestamp",),
        actor=("Account",), target=("Recipient",), ids=("Email ID",),
        attrs=("Subject Line", "Source File", "Attachment Name")),
    "emulated storage metadata - videos.tsv": m("media", "media_indexed", time=("Date Added",),
        target=("Path",), attrs=("Date Modified", "Date Taken", "Owner Package Name", "Is Trashed?")),
    # High-volume datasets below are measurements, cache contents or app
    # configuration. Their timestamps do not prove discrete user actions.
    "netstats.tsv": m("network_usage", "network_usage_bucket", record_type="observation",
        time=("Bucket Start",), actor=("UID/Package",), attrs=("Duration", "Interface", "Usage Set", "Rx Bytes", "Tx Bytes")),
    "battery_usage_v4.tsv": m("device_usage", "battery_usage_sample", record_type="observation",
        time=("Timestamp",), actor=("Application",), attrs=("Package Name", "Foreground Usage (Seconds)", "Background Usage (Seconds)", "Battery Level (%)")),
    "fcm dump.tsv": m("notifications", "fcm_store_observation", record_type="observation",
        time=("Timestamp",), actor=("Package",), ids=("Record ID",), attrs=("Key", "Originating File")),
    "image manager cache.tsv": m("photos", "image_manager_cache_entry", record_type="observation",
        time=("Timestamp Last Modified",), target=("Filename",), attrs=("Source File",)),
    "runtimeperms.tsv": m("permissions", "runtime_permission_metadata", record_type="observation"),
    "app ops permissions.tsv": m("permissions", "app_ops_permission_metadata", record_type="observation"),
    "app ops permission modes.tsv": m("permissions", "app_ops_mode_metadata", record_type="observation"),
    "discretenative.tsv": m("permissions", "discrete_permission_access_record", record_type="observation"),
    "turbo - phone battery.tsv": m("device_usage", "phone_battery_metadata", record_type="observation"),
    "fitbit - sleep detail.tsv": m("health_activity", "sleep_detail_observation", record_type="observation"),
    "airguard airtag tracker.tsv": m("bluetooth", "tracker_metadata_observation", record_type="observation"),
    "network action predictor.tsv": m("network_usage", "network_prediction_observation", record_type="observation"),
    "browser data - localstorage (mister skinnylegs).tsv": m("browser", "browser_local_storage", record_type="observation"),
    "browser data - sessionstorage (mister skinnylegs).tsv": m("browser", "browser_session_storage", record_type="observation"),
    "gboard - sessions.tsv": m("keyboard", "keyboard_session_metadata", record_type="observation"),
    "fcm decoded - tiktok.tsv": m("notifications", "tiktok_fcm_cache", record_type="observation"),
    "android battery stats daily.tsv": m("device_usage", "battery_daily_summary", record_type="observation"),
    "waze - text-to-speech navigation.tsv": m("navigation", "navigation_voice_guidance", record_type="observation"),
    "google maps voice guidance.tsv": m("navigation", "navigation_voice_guidance", record_type="observation"),
    "tiktok - account.tsv": m("accounts", "tiktok_account_metadata", record_type="observation"),
    "app standby buckets.tsv": m("app_usage", "app_standby_metadata", record_type="observation"),
    "package state per user.tsv": m("installed_apps", "package_user_state_metadata", record_type="observation"),
    "packagegplinks.tsv": m("installed_apps", "package_link_metadata", record_type="observation"),
    "files by google - files master.tsv": m("filesystem", "file_manager_index", record_type="observation"),
    "android dropbox - other entries.tsv": m("system_logs", "android_dropbox_observation", record_type="observation"),
    "snapchat - streamed media (exoplayer).tsv": m("snapchat_media", "streaming_cache_entry", record_type="observation"),
    "mewe - reactions.tsv": m("mewe", "reaction_observation", record_type="observation"),
    "settings global.tsv": m("settings", "android_global_setting", record_type="observation"),
    "reddit - cached videos (exoplayer).tsv": m("social_media", "reddit_video_cache", record_type="observation"),
    "tiktok - downloads.tsv": m("downloads", "tiktok_download_record", record_type="observation",
        time=("Download Start",), target=("URL",), attrs=("Download Finish", "Status (as stored)", "Save Path")),
    "authentication tokens.tsv": m("accounts", "authentication_token_metadata", record_type="observation"),
    "exoplayer - rejoined cached media.tsv": m("media", "streaming_media_cache", record_type="observation"),
    "android dropbox - app crashes, anrs and errors.tsv": m("system_logs", "app_crash_observation", record_type="observation"),
    "simplestorage - app launch.tsv": m("app_usage", "app_launch_observation", record_type="observation"),
    "mega.tsv": m("cloud_storage", "cloud_app_observation", record_type="observation"),
    "silent phone - account and settings.tsv": m("accounts", "app_account_observation", record_type="observation"),
    "mega - cached media.tsv": m("cloud_storage", "cloud_media_cache", record_type="observation"),
    "google fit (gms) - activity sessions.tsv": m("health_activity", "activity_session_observation", record_type="observation",
        time=("Activity Start Time",), attrs=("Activity End Time", "Activity Type", "Contributing App")),
    "graphics stats per app per day.tsv": m("device_usage", "graphics_stats_observation", record_type="observation"),
    "google dialer phone lookup history.tsv": m("call_history", "phone_lookup_metadata", record_type="observation"),
    "dex usage (legacy) - cross-package code loads.tsv": m("system_logs", "cross_package_code_load", record_type="observation"),
    "garmin - sync.tsv": m("health_activity", "garmin_sync_metadata", record_type="observation"),
    "reddit - cached posts.tsv": m("social_media", "reddit_cached_post", record_type="observation"),
    "waze - track gps quality.tsv": m("navigation", "gps_quality_metadata", record_type="observation"),
    "session - preferences.tsv": m("settings", "session_preference", record_type="observation"),
    "ssaid per app.tsv": m("device_info", "per_app_ssaid_observation", record_type="observation"),
    "dex usage (legacy) - secondary dex loads.tsv": m("system_logs", "secondary_code_load", record_type="observation"),
    "gmail - label details.tsv": m("email", "mail_label_observation", record_type="observation"),
    "google call screen.tsv": m("call_history", "call_screen_observation", record_type="observation"),
    "settings system.tsv": m("settings", "android_system_setting", record_type="observation"),
    "account sync authorities.tsv": m("accounts", "sync_authority_metadata", record_type="observation"),
})

# Additional ALEAPP communication exports verified from the imported dataset.
EXACT.update({
    "fcm - skype and teams messages.tsv": m("notifications", "skype_teams_fcm_message_observed", record_type="observation",
        time=("FCM Timestamp",), actor=("Sender",), target=("Conversation ID",), attrs=("App", "Original Timestamp")),
    "gettr - messages.tsv": m("gettr", "cached_message_recorded", time=("Message Timestamp",),
        actor=("Sender",), target=("Conversation",), ids=("Message ID",),
        attrs=("Message Direction", "Updated Timestamp", "Deleted Timestamp", "Message Type")),
    "google chat - groups.tsv": m("google_chat", "group_metadata", record_type="observation",
        time=("Group Created Time",), actor=("Group Creator",), target=("Group Name",)),
    "google chat - users.tsv": m("google_chat", "user_metadata", record_type="observation",
        time=("Last Updated Time",), actor=("Name",), ids=("User ID",)),
    "google voice - calls.tsv": m("call_history", "google_voice_call_recorded", time=("Timestamp",),
        actor=("Caller",), target=("Recipient",), attrs=("Direction", "Call Status", "Duration")),
    "google voice - messages.tsv": m("google_voice", "cached_message_recorded", time=("Timestamp",),
        actor=("Sender",), target=("Conversation ID",), attrs=("Direction", "Read Status")),
    "imo - messages.tsv": m("imo", "cached_message_recorded", time=("Timestamp",),
        actor=("From ID",), target=("To ID",), attrs=("Direction", "Message Read")),
    "instagram - direct call events.tsv": m("instagram", "direct_call_recorded", time=("Timestamp",),
        actor=("Sender Username",), target=("Thread ID",), ids=("Call ID",),
        attrs=("Direction", "Action (as stored)", "Did Join (as stored)")),
    "kik chat metadata.tsv": m("kik", "chat_metadata", record_type="observation",
        time=("Chat End Time",), ids=("Chat ID",), attrs=("Retained",)),
    "kik messages.tsv": m("kik", "cached_message_recorded", time=("Timestamp",),
        actor=("Sender",), target=("Chat ID",), ids=("Message UID",),
        attrs=("Direction", "Read State Value", "Group Chat", "Status Message")),
    "line - call logs.tsv": m("line", "call_recorded", time=("Start Time",),
        actor=("From ID",), target=("To ID",), attrs=("Direction", "Call Type", "End Time")),
    "line - messages.tsv": m("line", "cached_message_recorded", time=("Start Time",),
        actor=("From ID",), target=("Thread ID",), attrs=("Direction", "To ID", "Attachment Type (as stored)")),
    "protonmail - messages.tsv": m("email", "cached_email_message", time=("Message Timestamp",),
        actor=("Sender",), target=("To List",), attrs=("Message Direction", "Folder", "Status", "Accessed Timestamp")),
    "snapchat - feeds.tsv": m("snapchat", "feed_metadata", record_type="observation",
        time=("Last Interaction Timestamp",), attrs=("Display Interaction Type", "Last Read Timestamp")),
    "snapchat - meo my eyes only.tsv": m("snapchat", "private_vault_configuration", record_type="observation"),
    "teams - call log.tsv": m("teams", "call_recorded", time=("Connect Time",),
        actor=("Originator",), target=("Target Participant Name",), attrs=("Call State", "Call Type", "Call Direction", "End Time")),
    "tiktok - messages.tsv": m("tiktok", "cached_message_recorded", time=("Timestamp",),
        actor=("UID",), target=("Conversation ID",), attrs=("Direction", "Deleted (as stored)", "Message Type (as stored)")),
    "viber - call logs.tsv": m("viber", "call_recorded", time=("Call Start Time",),
        actor=("Phone Number",), attrs=("Call Direction", "Call Type")),
    "viber - messages.tsv": m("viber", "cached_message_recorded", time=("Message Date",),
        actor=("From Phone Number",), target=("Thread ID",), attrs=("Direction", "Recipients", "Unread")),
    "wire messages.tsv": m("wire", "cached_message_recorded", time=("Date / Time Sent",),
        actor=("User Name",), ids=("Message ID",), attrs=("Message Type", "Date / Time Deleted")),
})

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
