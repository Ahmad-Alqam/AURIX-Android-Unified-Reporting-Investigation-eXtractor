"""Small, offline, independently verified image previews for the technical dossier.

Only local, acquisition-baseline-matching files can be embedded. Image model
labels are unverified interpretations, never assertions that an object is real.
This deliberately does not resolve external imported evidence roots or download
media; those sources require separate, explicit authorization and provenance.
"""
from __future__ import annotations

import base64
from io import BytesIO
import json
from pathlib import Path

MAX_EXHIBITS = 6
MAX_JSONL_BYTES = 15 * 1024 * 1024
MAX_IMAGE_BYTES = 20 * 1024 * 1024


def build_verified_exhibits(run: Path, *, limit: int = MAX_EXHIBITS) -> dict:
    result = {'items': [], 'candidates': 0, 'unavailable': 0,
              'note': 'Only source-hash-verified, locally collected images are embedded.'}
    manifest_path = run / 'manifest.json'
    findings_path = run / 'image-auto-gemini' / 'findings.jsonl'
    if (not manifest_path.is_file() or manifest_path.is_symlink() or
            not findings_path.is_file() or findings_path.is_symlink() or
            findings_path.stat().st_size > MAX_JSONL_BYTES):
        return result
    try:
        from PIL import Image, ImageOps, UnidentifiedImageError
        from image_analysis.source import image_candidates, resolve_image, sha256_bounded
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
        if manifest.get('source_type') != 'rooted_usb':
            result['note'] = 'Imported evidence roots are intentionally not reopened by reporting.'
            return result
        inventory = {r['source_path']: r for r in image_candidates(manifest)}
    except (ImportError, OSError, ValueError, KeyError, TypeError):
        return result

    picks = []
    try:
        with findings_path.open(encoding='utf-8') as stream:
            for line in stream:
                if len(line) > 256_000:
                    continue
                record = json.loads(line)
                if record.get('status') not in ('completed', 'reused'):
                    continue
                path = record.get('source_path')
                predictions = (record.get('prediction') or {}).get('detections') or []
                if not isinstance(predictions, list) or not path or path not in inventory:
                    continue
                for det in predictions:
                    if not isinstance(det, dict):
                        continue
                    label = str(det.get('category') or det.get('label') or 'visual indicator')[:80]
                    presence = str(det.get('presence') or 'uncertain')[:48]
                    if presence not in ('real_object_in_scene', 'depiction_only', 'uncertain'):
                        continue
                    # Prefer media from messaging apps over unrelated application
                    # artwork, then in-scene interpretations. This affects only
                    # which verified previews are displayed, never findings.
                    low_path = str(path).lower()
                    chat_app = any(pkg in low_path for pkg in (
                        'com.discord', 'com.snapchat.android', 'com.whatsapp',
                        'org.telegram.messenger', 'com.instagram.android',
                        'com.facebook.orca'))
                    score = (0 if chat_app else 1,
                             0 if presence == 'real_object_in_scene' else (1 if presence == 'uncertain' else 2))
                    picks.append((score, str(path), record, label, presence))
                    break
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return result

    picks.sort(key=lambda p: (p[0], p[1]))
    result['candidates'] = len(picks)
    chosen_hashes = set()
    label_counts = {}
    # Multiple paths for the same bytes remain visible in the annex/index;
    # one exhibit per unique source content is enough for the report preview.
    for _, path, record, label, presence in picks:
        if len(result['items']) >= limit:
            break
        item = inventory[path]
        try:
            source, expected, size = resolve_image(run, None, manifest, item)
            if size > MAX_IMAGE_BYTES or str(record.get('source_sha256','')).lower() != expected:
                raise ValueError('source size/hash mismatch')
            if expected in chosen_hashes or label_counts.get(label.lower(), 0) >= 2:
                continue
            verified_hash, verified_size = sha256_bounded(source, MAX_IMAGE_BYTES)
            if (verified_hash.lower(), verified_size) != (expected, size):
                raise ValueError('source baseline mismatch')
            relative = source.relative_to(run).as_posix()
            with Image.open(source) as opened:
                opened.load()
                if getattr(opened, 'n_frames', 1) > 1:
                    opened.seek(0)
                thumb = ImageOps.exif_transpose(opened).convert('RGB')
                thumb.thumbnail((650, 460))
                payload = BytesIO()
                thumb.save(payload, format='JPEG', quality=76, optimize=True)
            # Detect in-flight source changes before using the image.
            after_hash, after_size = sha256_bounded(source, MAX_IMAGE_BYTES)
            if (after_hash.lower(), after_size) != (expected, size):
                raise ValueError('source changed while preview generated')
            chosen_hashes.add(expected)
            label_counts[label.lower()] = label_counts.get(label.lower(), 0) + 1
            result['items'].append({
                'source_path': path,
                'source_sha256': expected,
                'source_local_path': relative,
                'source_bytes': size,
                'label': label,
                'presence': presence,
                'data_uri': 'data:image/jpeg;base64,' + base64.b64encode(payload.getvalue()).decode('ascii'),
            })
        except (OSError, ValueError, TypeError, KeyError, UnidentifiedImageError):
            result['unavailable'] += 1
    return result
