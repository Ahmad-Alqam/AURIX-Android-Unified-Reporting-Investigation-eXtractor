"""Offline navigation index of already-collected image evidence.

The index is supplementary report navigation, not a forensic acquisition step:
- List every image *candidate* from the original acquisition manifest.
- Link only SHA-256/size-verified regular collected files and verified derived images.
- Never copy, modify, or embed the source images in the index.
- Imported originals without their explicitly supplied evidence root are inventory-only.
- Never confuse Gemini's processed subset with the acquisition inventory.
"""
from __future__ import annotations

import hashlib
import html
import json
import os
from pathlib import Path
from urllib.parse import quote

from integrity.integrity_verification import IntegrityError
from image_analysis.source import (EXTENSIONS, HEX64, SourceError, image_candidates,
                                   load_manifest, resolve_image, sha256_bounded)

NAME = 'AURIX_Collected_Images.html'
MAX_VERIFY_BYTES = 128 * 1024 * 1024
MAX_INDEX_BYTES = 32 * 1024 * 1024
PREVIEW_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.webp', '.gif', '.bmp'}


def _file_href(target: Path, output_folder: Path) -> str:
    """A local-only link; source must already have passed safe resolution and hash checks."""
    try:
        rel = os.path.relpath(str(target), str(output_folder))
        return quote(Path(rel).as_posix(), safe='/')
    except ValueError:  # e.g. different Windows drive letters
        return target.as_uri()


def _verified(source: Path, digest: str, size: int) -> bool:
    if not isinstance(digest, str) or HEX64.fullmatch(digest) is None:
        return False
    if type(size) is not int or size < 0 or size > MAX_VERIFY_BYTES:
        return False
    try:
        return sha256_bounded(source, MAX_VERIFY_BYTES) == (digest.lower(), size)
    except (OSError, SourceError, IntegrityError, ValueError, TypeError):
        return False


def _entry(path: str, label: str, category: str, *, source: Path | None = None,
           digest: str = '', size: int | None = None, reason: str = '') -> dict:
    return {'path': path, 'filename': label, 'category': category, 'source': source,
            'sha256': digest, 'bytes': size, 'reason': reason}


def build_media_index(run: Path, output_folder: Path) -> dict:
    """Index original acquired images and derived local images with separate counts."""
    run = Path(run).resolve()
    output_folder = Path(output_folder).resolve()
    try:
        manifest = load_manifest(run)
    except (OSError, SourceError, ValueError, TypeError, KeyError):
        return {'filename': NAME, 'original_candidates': 0, 'original_verified': 0,
                'derived_candidates': 0, 'derived_verified': 0, 'entries': [],
                'verified_sources': []}
    entries: list[dict] = []
    candidates = list(image_candidates(manifest))
    for item in candidates:
        path = item.get('source_path')
        if not isinstance(path, str):
            continue
        name = path.rsplit('/', 1)[-1]
        if manifest['source_type'] != 'rooted_usb':
            entries.append(_entry(path, name, 'Original image', reason='Imported original: evidence root not provided to reporting'))
            continue
        if item.get('status') != 'collected':
            entries.append(_entry(path, name, 'Original image', reason='Not acquired; no file link'))
            continue
        try:
            source, digest, size = resolve_image(run, None, manifest, item)
            if not _verified(source, digest, size):
                raise SourceError('Source hash/size not verified')
            entries.append(_entry(path, name, 'Original image', source=source, digest=digest, size=size))
        except (SourceError, OSError, ValueError, KeyError, TypeError) as exc:
            entries.append(_entry(path, name, 'Original image', reason=f'Unavailable or not verified: {type(exc).__name__}'))

    # Derived images may be recovered from app databases or caches and are not
    # necessarily themselves acquired manifest files. Identify them separately.
    index_path = run / 'deep-app-media' / 'index.json'
    if index_path.is_file() and not index_path.is_symlink() and index_path.stat().st_size <= MAX_INDEX_BYTES:
        try:
            index = json.loads(index_path.read_text(encoding='utf-8'))
            expected = hashlib.sha256((run / 'manifest.json').read_bytes()).hexdigest()
            if index.get('manifest_sha256') == expected and isinstance(index.get('results'), list):
                from image_analysis.deep_media import resolve_derived
                for item in index['results']:
                    if not isinstance(item, dict) or item.get('deep_media_derived') is not True:
                        continue
                    path = item.get('source_path')
                    if not isinstance(path, str) or Path(path).suffix.lower() not in EXTENSIONS:
                        continue
                    label = path.rsplit('/', 1)[-1]
                    try:
                        source, digest, size = resolve_derived(run, item)
                        if not _verified(source, digest, size):
                            raise SourceError('Derived image hash/size not verified')
                        entries.append(_entry(path, label, 'Derived image', source=source, digest=digest, size=size))
                    except (SourceError, OSError, ValueError, TypeError):
                        entries.append(_entry(path, label, 'Derived image', reason='Derived file unavailable or not verified'))
        except (OSError, ValueError, KeyError, TypeError, ImportError):
            pass

    # A file can be listed more than once in a derivation index; one inventory
    # entry per (category, source path) is sufficient, not content deduplication.
    unique = {(e['category'], e['path']): e for e in entries}
    entries = sorted(unique.values(), key=lambda e: (0 if e['category'] == 'Original image' else 1, e['path'].lower()))
    verified = [e for e in entries if e['source'] is not None]
    for e in verified:
        e['href'] = _file_href(e['source'], output_folder)
        e['preview'] = Path(e['path']).suffix.lower() in PREVIEW_EXTENSIONS and (e['bytes'] or 0) <= 20 * 1024 * 1024
    return {
        'filename': NAME,
        'original_candidates': len([e for e in entries if e['category'] == 'Original image']),
        'original_verified': len([e for e in verified if e['category'] == 'Original image']),
        'derived_candidates': len([e for e in entries if e['category'] == 'Derived image']),
        'derived_verified': len([e for e in verified if e['category'] == 'Derived image']),
        'entries': entries,
        'verified_sources': [(e['source'], e['sha256'], e['bytes']) for e in verified],
    }


def render_media_index(index: dict, *, case_id: str, run_id: str) -> str:
    """Static, script-free, locally browsable HTML with no cloud dependencies."""
    esc = lambda v: html.escape(str(v), quote=True)
    cards = []
    for e in index['entries']:
        location = e['path']
        heading = esc(e['filename'])
        category = esc(e['category'])
        if e.get('href'):
            href = esc(e['href'])
            media = (f'<a class="thumb" href="{href}"><img loading="lazy" src="{href}" alt="Collected image preview"></a>'
                     if e.get('preview') else '<div class="thumb empty">Preview not supported</div>')
            title = f'<a href="{href}">{heading}</a>'
            state = 'Verified local file · open original'
        else:
            media = '<div class="thumb empty">No verified local preview</div>'
            title = heading
            state = esc(e.get('reason', 'Unavailable'))
        sha = (f'<p class="hash">SHA-256: {esc(e["sha256"])}</p>' if e.get('sha256') else '')
        cards.append(f'<article class="item">{media}<h3>{title}</h3><p class="tag">{category} · {state}</p>'
                     f'<p class="path">{esc(location)}</p>{sha}</article>')
    counts = (f"{index['original_verified']} acquired image(s) verified out of {index['original_candidates']} candidate(s); "
              f"{index['derived_verified']} derived image(s) verified out of {index['derived_candidates']} candidate(s).")
    return ('''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>AURIX | Collected image inventory</title><style>
:root{font-family:Segoe UI,Arial,sans-serif;color:#152033;background:#f2f5fa}body{margin:0 auto;max-width:1180px;padding:25px 22px 50px}
h1{font-size:1.7rem;margin:0 0 7px}p{line-height:1.5}a{color:#0b3d91}header{border-bottom:3px solid #0b3d91;margin-bottom:24px;padding-bottom:16px}
.count{font-weight:600}.warning{background:#fff8e8;border-left:3px solid #b88328;padding:12px 16px;font-size:.94rem}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:16px}.item{background:white;border:1px solid #d3dce8;border-radius:6px;overflow:hidden;overflow-wrap:anywhere}
.item h3{font-size:.95rem;margin:10px 12px 4px}.item p{font-size:.78rem;margin:4px 12px 10px;color:#536075}.thumb{height:165px;background:#e7edf6;display:flex;align-items:center;justify-content:center}
.thumb img{display:block;max-width:100%;max-height:100%;object-fit:contain}.empty{font-size:.88rem;color:#58647a}.hash{font-family:Consolas,monospace;font-size:.69rem!important}
</style></head><body><header><h1>Collected image inventory</h1><p><b>Case:</b> ''' + esc(case_id) + ' &nbsp; <b>Run:</b> ' + esc(run_id) +
     '</p><p class="count">' + esc(counts) + '''</p><div class="warning">Local evidence navigation only. Links work only while the original case folder remains accessible; moving or sharing a PDF alone does not include these pictures.
Original acquisition images and derived application images are listed separately. A candidate without a verified file has no clickable source link.
These files are not automatically confirmed to be attachments in recovered conversations. This inventory is not limited to images processed by Gemini.
Only files with recognized image extensions in the acquisition inventory and indexed derived images are listed; other unrecognized or inaccessible media may exist.</div></header><main class="grid">''' +
     ''.join(cards) + '</main></body></html>')
