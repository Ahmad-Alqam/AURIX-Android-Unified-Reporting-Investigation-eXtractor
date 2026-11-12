"""Conservative, deterministic entity extraction for forensic cross-source links."""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

URL_RE = re.compile(r"https?://[^\s<>\"'`\\]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}(?![\w.-])")
PHONE_RE = re.compile(r"(?<!\w)\+\d[\d\s().-]{7,18}\d(?!\w)")
HEX_RE = re.compile(r"^[a-fA-F0-9]{64}$")
ENTITY_CAP = 25


def normalized_url(value: str) -> str | None:
    """Match exact normalized URLs, not merely common domains.

    Preserves path and query strings (which may distinguish evidence).
    """
    value = value.rstrip(".,;!?)]}>")
    try:
        p = urlsplit(value)
        if p.scheme.lower() not in ("http", "https") or not p.hostname:
            return None
        host = p.hostname.casefold().rstrip(".")
        port = p.port
        if port and port != (443 if p.scheme.lower() == "https" else 80):
            host += f":{port}"
        if p.username or p.password:  # never store credentials from URLs as entities
            return None
        return urlunsplit((p.scheme.lower(), host, p.path or "/", p.query, ""))
    except (ValueError, TypeError):
        return None


def extract_entities(raw_data: dict, actor: object = None, target: object = None,
                     *, category: str = "") -> list[tuple[str, str]]:
    """Entities derived from record content; never infer identities from usernames.

    Phone numbers require an explicit country prefix and a communication/contact
    context. IDs and generic numerals are *not* treated as phone numbers.
    """
    fields: list[tuple[str, str]] = []
    if isinstance(raw_data, dict):
        for key, value in raw_data.items():
            if isinstance(value, (str, int, float)) and value is not None:
                fields.append((str(key), str(value)[:4096]))
    for label, value in (("actor", actor), ("target", target)):
        if isinstance(value, str):
            fields.append((label, value[:4096]))
    found: set[tuple[str, str]] = set()
    communication = category.casefold() in {
        "sms", "call_history", "contacts", "discord", "whatsapp", "telegram",
        "snapchat", "messages", "email", "social_media", "instagram", "messenger",
    }
    for key, value in fields:
        key = key.casefold()
        if any(secret in key for secret in ("password", "access_token", "refresh_token", "private_key", "api_key",
                                                 "bearer", "cookie", "credential", "secret", "authorization")):
            continue
        for m in URL_RE.finditer(value):
            url = normalized_url(m.group())
            if url:
                found.add(("url", url))
        for m in EMAIL_RE.finditer(value):
            found.add(("email", m.group().casefold()))
        if communication or any(word in key for word in ("phone", "mobile", "telephone")):
            for m in PHONE_RE.finditer(value):
                digits = re.sub(r"\D", "", m.group())
                if 9 <= len(digits) <= 15:
                    found.add(("phone", "+" + digits))
        if any(word in key for word in ("file sha256", "image sha256", "content sha256", "media sha256")):
            if HEX_RE.fullmatch(value.strip()):
                found.add(("sha256", value.casefold()))
        if len(found) > ENTITY_CAP * 2:
            break
    return sorted(found)[:ENTITY_CAP]


def normalized_media_path(value: str) -> str | None:
    """Canonical exact Android media path, never basename-only matching.

    /sdcard and /storage/emulated/0 are the same Android user-0 storage
    mount. The canonicalization deliberately does not resolve other paths.
    """
    if not isinstance(value, str):
        return None
    path = value.strip().replace('\\', '/').split('?', 1)[0]
    if not path or '\x00' in path or any(x in ('..', '.') for x in path.split('/')):
        return None
    if path.startswith('/sdcard/'):
        path = '/storage/emulated/0/' + path[len('/sdcard/'):]
    elif path.startswith('sdcard/'):
        path = '/storage/emulated/0/' + path[len('sdcard/'):]
    elif path.startswith('data/media/0/'):
        path = '/storage/emulated/0/' + path[len('data/media/0/'):]
    elif path.startswith('/data/media/0/'):
        path = '/storage/emulated/0/' + path[len('/data/media/0/'):]
    if not path.startswith('/storage/emulated/0/') or len(path) > 2048:
        return None
    return path


def extract_media_paths(raw_data: dict, target: object, category: str) -> set[str]:
    """Only explicitly recorded local media paths, never shell-command text.

    Do not use 'Source DB Path' or any generic unrelated path; those refer to
    containers/indexes, not the image/attachment itself.
    """
    media_categories = {'photos', 'media', 'downloads', 'filesystem', 'ai_image',
                        'image', 'video', 'attachments'}
    allowed_keys = {'path', 'file path', 'media path', 'attachment path',
                    'local path', 'image path', 'download path'}
    paths: set[str] = set()
    if not isinstance(raw_data, dict):
        raw_data = {}
    for key, val in raw_data.items():
        label = str(key).casefold().strip()
        if label not in allowed_keys or not isinstance(val, str):
            continue
        if label in {'path', 'file path', 'local path'} and category not in media_categories:
            continue
        canonical = normalized_media_path(val)
        if canonical:
            paths.add(canonical)
    if category in media_categories and isinstance(target, str):
        canonical = normalized_media_path(target)
        if canonical: paths.add(canonical)
    return paths
