"""Bounded media recovery from Android trash, SQLite freelists and app containers.

These sources may contain recoverable *copies* of deleted media. The routines
cannot reverse FBE, TRIM, or missing raw blocks. A carved image is NOT
certification that it was deleted or that its original is missing.
"""
from __future__ import annotations

import base64
import gzip
import io
import re
import zipfile
from pathlib import PurePosixPath

from .media_carving import MAX_MEDIA_BYTES, MAX_HITS_PER_CARRIER, carve_images, image_valid

MAX_CONTAINER = 96*1024*1024
MAX_ZIP_ITEMS = 128
MAX_FREELIST_PAGES = 512
B64_PATTERN = re.compile(rb'data:image/(?:png|jpeg|jpg|webp|gif|bmp);base64,([a-zA-Z0-9+/=\r\n]{80,28000000})', re.I)


def recovery_class(source_path: str) -> str:
    path = '/'+source_path.replace('\\','/').lower().lstrip('/')
    name = PurePosixPath(path).name
    if (name.startswith(('.trashed-', 'trashed-', '.pending-'))
        or any(part in path for part in ('/.trash/', '/trash/', '/.recycle/', '/recyclebin/', '/recycle/'))):
        return 'trash_retained'  # NOT raw deleted-block recovery
    if any(part in path for part in ('/.thumbnails/', '/thumbnails/', '/thumbnail/', '/thumbs/')) or name.startswith('thumb'):
        return 'thumbnail_cache'
    if '/cache/' in path or '/app_webview/' in path:
        return 'app_cache'
    if '/databases/' in path or name.endswith(('.db','.sqlite','.sqlite3')):
        return 'app_database'
    return 'other_accessible_file'


def supported_scope(source_path: str) -> bool:
    p = '/' + source_path.replace('\\','/').lower().lstrip('/')
    app_roots = ('/data/user/','/data/user_de/','/data/data/','/sdcard/android/data/',
                 '/sdcard/android/media/','/media/0/android/data/', '/media/0/android/media/')
    shared_roots = ('/sdcard/dcim/','/sdcard/pictures/','/sdcard/download/',
                    '/sdcard/.trash/','/sdcard/movies/','/sdcard/whatsapp/',
                    '/media/0/dcim/','/media/0/pictures/','/media/0/download/')
    return any(p.startswith(prefix) for prefix in (*app_roots,*shared_roots))


def sqlite_freelist_pages(data: bytes):
    """Yield (page_number, absolute_offset, page_bytes) for SQLite free pages.

    Traverse the freelist linked from the main database header; never scan
    unrelated live allocated pages and call them deleted. Results are *possible*
    residual media, not validated recovered SQLite rows.
    """
    if len(data) < 100 or data[:16] != b'SQLite format 3\x00': return
    page_size = int.from_bytes(data[16:18], 'big')
    if page_size == 1: page_size = 65536
    if page_size < 512 or page_size > 65536 or page_size & (page_size-1): return
    if len(data) // page_size <= 1: return
    trunk = int.from_bytes(data[32:36], 'big')
    max_pages = min(int.from_bytes(data[36:40], 'big'), MAX_FREELIST_PAGES)
    seen = set()
    emitted = 0
    while trunk and emitted < max_pages and trunk not in seen:
        seen.add(trunk)
        off = (trunk-1)*page_size
        if off + page_size > len(data) or off < page_size: break
        page = data[off:off+page_size]
        yield trunk, off, page
        emitted += 1
        next_trunk = int.from_bytes(page[:4], 'big')
        leaves = min(int.from_bytes(page[4:8], 'big'), (page_size-8)//4, max_pages-emitted)
        for j in range(leaves):
            leaf = int.from_bytes(page[8+4*j:12+4*j], 'big')
            leaf_offset = (leaf-1)*page_size
            if leaf > 1 and leaf not in seen and leaf_offset + page_size <= len(data):
                seen.add(leaf)
                yield leaf, leaf_offset, data[leaf_offset:leaf_offset+page_size]
                emitted += 1
        trunk = next_trunk


def container_media(data: bytes):
    """Yield (bytes, entry_name, extraction_method) from safe known containers.

    Decompression is capped. Encrypted ZIP entries are skipped. Path entries
    are metadata only, never written to disk; no traversal/executable payloads.
    """
    if len(data) > MAX_CONTAINER: return
    if data.startswith(b'PK\x03\x04'):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                for entry in zf.infolist()[:MAX_ZIP_ITEMS]:
                    if entry.is_dir() or entry.flag_bits & 1 or entry.file_size > MAX_MEDIA_BYTES:
                        continue
                    # ZIP names are provenance strings, not output paths.
                    if entry.compress_size > MAX_MEDIA_BYTES: continue
                    with zf.open(entry) as f:
                        raw = f.read(MAX_MEDIA_BYTES + 1)
                    if len(raw) > MAX_MEDIA_BYTES: continue
                    for image, offset, method in carve_images(raw):
                        yield image, f'zip:{entry.filename}:offset:{offset}', 'archive_image'
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            return
    elif data.startswith(b'\x1f\x8b'):
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                raw = f.read(MAX_MEDIA_BYTES+1)
            if len(raw) <= MAX_MEDIA_BYTES:
                for image, offset, method in carve_images(raw):
                    yield image, f'gzip:offset:{offset}', 'compressed_cache_image'
        except (OSError, EOFError, ValueError):
            return


def inline_base64_media(data: bytes):
    """Only decode explicit data:image/*;base64 strings, never arbitrary text."""
    for match in list(B64_PATTERN.finditer(data[:MAX_CONTAINER]))[:MAX_HITS_PER_CARRIER]:
        raw_encoded = re.sub(rb'\s+',b'',match.group(1))
        if len(raw_encoded) > MAX_MEDIA_BYTES * 2: continue
        try:
            decoded = base64.b64decode(raw_encoded, validate=True)
        except (ValueError, base64.binascii.Error):
            continue
        if image_valid(decoded):
            yield decoded, match.start(), 'inline_base64_image'
