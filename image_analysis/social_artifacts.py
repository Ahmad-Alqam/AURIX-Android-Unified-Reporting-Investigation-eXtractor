"""Conservative read-only extraction of plaintext *candidate* social-app records.

This is deliberately schema-agnostic and does NOT claim to decrypt or fully
parse Discord/Snapchat/WhatsApp/Telegram/Instagram/Messenger conversations.
Structured rows are marked unverified_schema_candidate. No remote service calls.
"""
from __future__ import annotations

import json
import re
import sqlite3
import os
import tempfile
from pathlib import Path

PACKAGE_MARKERS = {
    'discord': ('com.discord',),
    'snapchat': ('com.snapchat.android',),
    'whatsapp': ('com.whatsapp', 'com.whatsapp.w4b'),
    'telegram': ('org.telegram.messenger', 'org.thunderdog.challegram'),
    'instagram': ('com.instagram.android',),
    'messenger': ('com.facebook.orca',),
}
TABLE_TYPES = {
    'message': 'message_candidate', 'chat': 'chat_candidate',
    'conversation': 'conversation_candidate', 'channel': 'channel_candidate',
    'profile': 'profile_candidate', 'attachment': 'attachment_candidate',
    'media': 'media_candidate', 'story': 'story_candidate',
}
COLUMN_MATCH = re.compile(
    r'(^id$|^_id$|message|text|body|content|attachment|media|image|photo|file|uri|url|sender|'
    r'author|user_id|channel|chat_id|conversation|thread|timestamp|created|sent_at|date|mime|story|profile|avatar)',
    re.IGNORECASE)
SECRET_COLUMN = re.compile(r'(password|auth|secret|token|cookie|session|credential|key|hash|salt|nonce|cipher|encrypted)',re.I)
MAX_ROWS_PER_TABLE = 1200
MAX_RECORDS_PER_DB = 3500
MAX_FIELDS = 20
MAX_VALUE_CHARS = 512


def package_for(source_path: str) -> str | None:
    normalized = '/' + source_path.replace('\\','/').lower().strip('/') + '/'
    for app, markers in PACKAGE_MARKERS.items():
        if any('/'+marker+'/' in normalized for marker in markers):
            return app
    return None


def _label(name: str):
    low = name.lower()
    for fragment, typ in TABLE_TYPES.items():
        if fragment in low:
            return typ
    return None


def _plain_value(value):
    if value is None or isinstance(value, bytes): return None
    if isinstance(value, (int, float)) and not isinstance(value, bool): return value
    if isinstance(value, str):
        trimmed = value[:MAX_VALUE_CHARS]
        if not trimmed.strip(): return None
        return trimmed
    return None


def scan_social_sqlite(connection: sqlite3.Connection, *, source_path: str,
                       source_sha256: str, max_records: int = MAX_RECORDS_PER_DB):
    """Yield clearly labeled recoverable *plaintext candidate* DB rows."""
    app = package_for(source_path)
    if not app: return
    emitted = 0
    try:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT 150").fetchall()
    except sqlite3.Error:
        return
    for (table,) in tables:
        if emitted >= max_records: break
        if not isinstance(table, str) or not _label(table): continue
        escaped_table = '"'+table.replace('"', '""')+'"'
        try:
            schema = connection.execute(f'PRAGMA table_info({escaped_table})').fetchall()
        except sqlite3.Error:
            continue
        columns = [c[1] for c in schema if isinstance(c[1],str)
                   and COLUMN_MATCH.search(c[1]) and not SECRET_COLUMN.search(c[1])][:MAX_FIELDS]
        if not columns: continue
        expr = ','.join('"'+c.replace('"','""')+'"' for c in columns)
        try:
            query = connection.execute(f'SELECT {expr} FROM {escaped_table} LIMIT ?',
                                       (min(MAX_ROWS_PER_TABLE, max_records-emitted),))
            for row_index, values in enumerate(query,1):
                fields = {col: val for col, raw in zip(columns,values)
                          if (val := _plain_value(raw)) is not None}
                if not fields: continue
                emitted += 1
                yield {'app':app, 'artifact_kind':_label(table),
                       'interpretation':'unverified_schema_candidate',
                       'source_path':source_path, 'source_sha256':source_sha256,
                       'sqlite_table':table, 'row_index':row_index, 'fields':fields}
        except sqlite3.Error:
            continue


def write_jsonl(path, rows):
    """Atomic JSONL export, no generated report/dashboard."""
    path=Path(path)
    if path.is_symlink(): raise RuntimeError('Unsafe linked artifact destination')
    name=None
    try:
        with tempfile.NamedTemporaryFile('w',encoding='utf-8',newline='\n',
                                         dir=path.parent,prefix='.aurix-social-',delete=False) as f:
            name=f.name
            for row in rows:
                f.write(json.dumps(row,ensure_ascii=False,separators=(',',':'))+'\n')
            f.flush(); os.fsync(f.fileno())
        os.replace(name,path)
    finally:
        if name: Path(name).unlink(missing_ok=True)


def scan_social_json(data: bytes, *, source_path: str, source_sha256: str,
                     max_records: int = 500):
    """Inspect bounded JSON documents for recognizable plaintext app artifacts.

    A JSON node is emitted only when it contains message/chat/media-related
    field names. Embedded secrets are excluded by column name. Does not
    interpret app-specific encrypted/protobuf stores or fetch remote URLs.
    """
    app = package_for(source_path)
    if not app or len(data) > 4*1024*1024:
        return []
    try:
        root = json.loads(data.decode('utf-8'))
    except (UnicodeError, ValueError):
        return []
    found = []
    pending = [(root, '$', 0)]
    visited = 0
    while pending and len(found) < max_records and visited < 5000:
        node, location, depth = pending.pop()
        visited += 1
        if depth > 6: continue
        if isinstance(node, list):
            for i, member in reversed(list(enumerate(node[:500]))):
                if isinstance(member,(dict,list)):
                    pending.append((member, f'{location}[{i}]', depth+1))
        elif isinstance(node, dict):
            values = {str(k):clean for k,raw in list(node.items())[:100]
                      if isinstance(k,str) and COLUMN_MATCH.search(k)
                      and not SECRET_COLUMN.search(k)
                      and (clean := _plain_value(raw)) is not None}
            names = ' '.join(values).lower()
            typ = next((label for part,label in TABLE_TYPES.items() if part in names), None)
            if typ and values:
                found.append({'app':app, 'artifact_kind':typ,
                              'interpretation':'unverified_json_candidate',
                              'source_path':source_path, 'source_sha256':source_sha256,
                              'json_location':location, 'fields':values})
            for key, child in list(node.items())[:100]:
                if isinstance(child,(dict,list)) and not SECRET_COLUMN.search(str(key)):
                    pending.append((child, f'{location}.{str(key)[:80]}', depth+1))
    return found
