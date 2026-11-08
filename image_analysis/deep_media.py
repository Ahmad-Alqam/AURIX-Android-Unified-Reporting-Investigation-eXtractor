"""Bounded, read-only discovery of images inside already inventoried Android app files.

No block-device access, deleted-file recovery, credential extraction, or arbitrary
filesystem crawling. Derived images have individual hashes and a parent SHA-256
provenance link. The acquisition manifest is never rewritten.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import sqlite3
import tempfile
from pathlib import Path, PurePosixPath

from .source import (SourceError, HEX64, load_manifest, locate_run, safe_resolve,
                     sha256_bounded, image_candidates)
from .media_carving import (image_valid, carve_images, group_similar,
                            video_keyframe, MAX_MEDIA_BYTES)
from .media_recovery import (recovery_class, supported_scope,
                             sqlite_freelist_pages, container_media, inline_base64_media)
from .social_artifacts import (package_for, scan_social_sqlite, scan_social_json,
                               write_jsonl)

OUTPUT = "deep-app-media"
MAX_CARRIER = 96 * 1024 * 1024
MAX_VIDEO_CARRIER = 256 * 1024 * 1024
MAX_SOCIAL_RECORDS = 20_000
MAX_VISUAL_GROUPING = 800
MAX_BLOB = MAX_MEDIA_BYTES
MAX_ROWS_PER_TABLE = 10000
MAX_RECORDS = 5000
MAX_SOURCE_FILES = 15000
MAX_TABLES = 100
MAX_COLUMNS = 40
MAX_PIXELS = 30_000_000
IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".bmp"}
DB_EXTS = {".db", ".sqlite", ".sqlite3"}
SQL_IDENTIFIER = re.compile(r"^[\w .:\-]+$", re.UNICODE)


class DeepMediaError(RuntimeError):
    pass


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_json(path: Path, obj) -> None:
    if path.is_symlink():
        raise DeepMediaError('Unsafe linked output file')
    name = None
    try:
        with tempfile.NamedTemporaryFile('w',encoding='utf-8',dir=path.parent,
                                         prefix='.aurix-json-',delete=False) as fh:
            name = fh.name
            json.dump(obj, fh, ensure_ascii=False, indent=2, sort_keys=True)
            fh.flush(); os.fsync(fh.fileno())
        os.replace(name, path)
    finally:
        if name:
            Path(name).unlink(missing_ok=True)


def _app_path(path: str) -> bool:
    return supported_scope(path)


def _valid_image(data: bytes) -> str | None:
    return image_valid(data)


def _safe_original(run: Path, root: Path | None, manifest: dict, record: dict,
                   *, limit: int = MAX_CARRIER):
    if record.get("status") not in {"collected", "hashed_baseline"}:
        raise SourceError("Record is not verified collected or hashed-baseline")
    size, digest = record.get("size_bytes"), record.get("sha256")
    if type(size) is not int or size < 0 or size > limit:
        raise SourceError("Carrier exceeds bounded size policy")
    if not isinstance(digest, str) or not HEX64.fullmatch(digest):
        raise SourceError("Missing carrier SHA-256")
    if manifest["source_type"] == "rooted_usb":
        rel = record.get("local_path")
        if not isinstance(rel, str) or not rel.startswith("collected/"):
            raise SourceError("Invalid collected path")
        original = safe_resolve(run, rel)
    else:
        if root is None:
            raise SourceError("Original extraction root is required")
        original = safe_resolve(root, record["source_path"])
    actual_hash, actual_size = sha256_bounded(original, limit)
    if actual_hash != digest.lower() or actual_size != size:
        raise SourceError("Carrier hash/size changed since manifest baseline")
    return original, digest.lower(), size


def _derive(out: Path, data: bytes, *, parent: str, parent_sha: str,
            kind: str, table: str | None = None, column: str | None = None,
            row_index: int | None = None, offset: int | None = None):
    extension = _valid_image(data)
    if not extension:
        return None
    digest = _sha(data)
    # Prefix prevents collision with original source paths; content address makes
    # repeated runs stable, including alternate database rows with same pixels.
    relative = f"{OUTPUT}/images/{digest}.{extension}"
    dest = out / "images" / f"{digest}.{extension}"
    if dest.is_symlink():
        raise DeepMediaError("Derived image path is a symlink")
    if dest.exists():
        actual, actual_size = sha256_bounded(dest, MAX_BLOB)
        if (actual, actual_size) != (digest, len(data)):
            raise DeepMediaError("Previously extracted image changed")
    else:
        tmp = dest.with_suffix(dest.suffix + ".part")
        if tmp.is_symlink() or tmp.exists():
            raise DeepMediaError("Untrusted extraction temporary file exists")
        try:
            with tmp.open("xb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, dest)
        finally:
            if tmp.exists():
                tmp.unlink()
    return {"source_path": relative, "sha256": digest, "size_bytes": len(data),
            "status": "derived_verified", "deep_media_derived": True,
            "provenance": {"parent_source_path": parent,
                           "parent_source_sha256": parent_sha,
                           "extraction_method": kind, "sqlite_table": table,
                           "sqlite_column": column, "row_index": row_index,
                           "byte_offset": offset,
                           "source_class": ("sqlite_freelist_residue" if kind == "sqlite_freelist_carve"
                                            else recovery_class(parent)),
                           "app": package_for(parent)}}


def _scan_database(original: Path, record: dict, parent_hash: str, out: Path,
                   run: Path, root: Path | None, manifest: dict, remaining: int,
                   social: list[dict]):
    """Verified SQLite snapshot, BLOB media carving, freelist residue, social leads."""
    results = []
    if remaining <= 0:
        return results
    with tempfile.TemporaryDirectory(prefix="aurix-deep-sqlite-") as d:
        copy = Path(d) / "artifact.db"
        shutil.copyfile(original, copy)
        rec_map = {r.get("source_path"): r for r in manifest["records"] if isinstance(r, dict)}
        for suffix in ("-wal", "-shm"):
            companion = rec_map.get(str(record["source_path"]) + suffix)
            if not companion:
                continue
            try:
                companion_path, _, _ = _safe_original(run, root, manifest, companion)
                shutil.copyfile(companion_path, Path(str(copy) + suffix))
            except (SourceError, OSError):
                continue
        try:
            con = sqlite3.connect(f"file:{copy.as_posix()}?mode=ro", uri=True, timeout=2)
        except sqlite3.Error:
            return results
        try:
            con.execute("PRAGMA query_only=ON")
            con.execute("PRAGMA busy_timeout=1000")
            con.set_progress_handler(lambda: 1, 2_000_000)
            try:
                tables = con.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' LIMIT ?", (MAX_TABLES,)).fetchall()
            except sqlite3.Error:
                tables = []
            for (table,) in tables:
                if len(results) >= remaining:
                    break
                if not isinstance(table, str) or not SQL_IDENTIFIER.fullmatch(table):
                    continue
                escaped_table = '"' + table.replace('"', '""') + '"'
                try:
                    columns = con.execute(f"PRAGMA table_info({escaped_table})").fetchall()[:MAX_COLUMNS]
                except sqlite3.Error:
                    continue
                candidates = [c[1] for c in columns if isinstance(c[1], str)
                              and ("BLOB" in str(c[2]).upper()
                                   or re.search(r"(?:image|photo|thumb|avatar|media|data|payload|bytes|content)", c[1], re.I))]
                for column in candidates[:12]:
                    if len(results) >= remaining:
                        break
                    escaped_column = '"' + column.replace('"', '""') + '"'
                    try:
                        cursor = con.execute(f"SELECT {escaped_column} FROM {escaped_table} LIMIT ?", (MAX_ROWS_PER_TABLE,))
                        for rownum, (value,) in enumerate(cursor, 1):
                            if len(results) >= remaining:
                                break
                            if not isinstance(value, bytes) or len(value) > MAX_CARRIER:
                                continue
                            for media, offset, method in carve_images(value,
                                                      max_hits=min(32, remaining-len(results))):
                                found = _derive(out, media, parent=record["source_path"],
                                                parent_sha=parent_hash,
                                                kind="sqlite_blob" if method == "whole_file_signature" else "sqlite_blob_embedded",
                                                table=table, column=column,
                                                row_index=rownum, offset=offset)
                                if found:
                                    results.append(found)
                            if not results or len(results) < remaining:
                                for media, offset, method in inline_base64_media(value):
                                    found = _derive(out, media, parent=record["source_path"],
                                                    parent_sha=parent_hash, kind=method,
                                                    table=table, column=column,
                                                    row_index=rownum, offset=offset)
                                    if found:
                                        results.append(found)
                    except sqlite3.Error:
                        continue
            if package_for(record['source_path']) and len(social) < MAX_SOCIAL_RECORDS:
                social.extend(scan_social_sqlite(con,
                    source_path=record['source_path'], source_sha256=parent_hash,
                    max_records=min(3500, MAX_SOCIAL_RECORDS-len(social))))
        finally:
            con.close()
        # SQLite freelist is a possible source of *residual* thumbnail bytes.
        # This does not prove a file was deleted and cannot recover overwritten
        # or encrypted pages. Carving is limited to individually free pages.
        if len(results) < remaining and copy.stat().st_size <= MAX_CARRIER:
            for _, absolute, page in sqlite_freelist_pages(copy.read_bytes()):
                if len(results) >= remaining:
                    break
                for media, offset, _ in carve_images(page, max_hits=min(32, remaining-len(results))):
                    found = _derive(out, media, parent=record['source_path'],
                                    parent_sha=parent_hash, kind='sqlite_freelist_carve',
                                    offset=absolute + offset)
                    if found:
                        results.append(found)
    return results


def _scan_file(original: Path, record: dict, digest: str, size: int,
               out: Path, remaining: int, social: list[dict]) -> list[dict]:
    path = record['source_path']
    suffix = PurePosixPath(path).suffix.lower()
    classification = recovery_class(path)
    results = []
    video_exts = {'.mp4', '.m4v', '.mov', '.3gp', '.webm', '.mkv'}
    if suffix in video_exts:
        # Do not send raw video to Gemini (image-only model stage).
        # Extract a locally decoded representative frame when ffmpeg is installed.
        frame = video_keyframe(original)
        if frame:
            image = _derive(out, frame, parent=path, parent_sha=digest,
                            kind='video_first_keyframe', offset=0)
            if image:
                results.append(image)
        return results
    if size > MAX_CARRIER or not remaining:
        return results
    # Limit primary cache inspection and never read an unverified source.
    data = original.read_bytes()
    if len(data) != size or _sha(data) != digest:
        raise SourceError('Carrier changed during deep scanning')
    if suffix == '.json' and len(social) < MAX_SOCIAL_RECORDS:
        social.extend(scan_social_json(data, source_path=path,
                      source_sha256=digest,
                      max_records=min(500,MAX_SOCIAL_RECORDS-len(social))))
    seen = set()
    def add(raw, method, off=None, container=None):
        if len(results) >= remaining:
            return
        derived = _derive(out, raw, parent=path, parent_sha=digest,
                          kind=method, offset=off)
        if not derived: return
        if container: derived['provenance']['container_entry'] = container[:512]
        if derived['sha256'] not in seen:
            results.append(derived); seen.add(derived['sha256'])
    if _valid_image(data) in {'heic','avif'}:
        add(data, 'whole_file_signature', 0)
    for raw, offset, method in carve_images(data, max_hits=min(32, remaining)):
        # Original .jpg/.png etc are already in image_candidates and processed
        # by Gemini; still explicitly inventory retained-trash/thumbnail copies.
        if method == 'whole_file_signature' and suffix in IMAGE_EXTS and classification not in {'trash_retained','thumbnail_cache'}:
            continue
        add(raw, method, offset)
    if len(results) < remaining:
        for raw, off, method in inline_base64_media(data):
            add(raw, method, off)
    if len(results) < remaining:
        for raw, entry, method in container_media(data):
            add(raw, method, None, entry)
    return results


def run_deep_media(*, run_dir: Path, evidence_root: Path | None = None,
                   max_images: int = MAX_RECORDS) -> dict:
    """Idempotent, bounded extraction. Raises on source integrity mismatch."""
    run = locate_run(Path(run_dir))
    manifest = load_manifest(run)
    root = Path(evidence_root).expanduser().resolve(strict=True) if evidence_root else None
    if manifest["source_type"] == "imported_directory" and root is None:
        raise DeepMediaError("Imported datasets require the original extraction path")
    if manifest["source_type"] == "rooted_usb" and root is not None:
        raise DeepMediaError("Rooted USB runs use collected files, not an external source root")
    if not 1 <= max_images <= MAX_RECORDS:
        raise DeepMediaError("max_images must be in 1..5000")
    out = run / OUTPUT
    if out.is_symlink() or (out.exists() and not out.is_dir()):
        raise DeepMediaError("Unsafe derived-media output directory")
    out.mkdir(exist_ok=True)
    images = out / "images"
    if images.is_symlink() or (images.exists() and not images.is_dir()):
        raise DeepMediaError("Unsafe derived-media image directory")
    images.mkdir(exist_ok=True)
    found = []
    seen = set()
    social_rows = []
    stats = {"source_candidates_examined": 0, "verified_carriers": 0,
             "skipped_size": 0, "unsupported_or_unreadable": 0,
             "invalid_or_changed_carriers": 0, "files_with_images": 0,
             "trash_media_sources": 0, "thumbnail_sources": 0,
             "video_frames": 0, "sqlite_freelist_media": 0,
             "social_candidate_rows": 0, "sources_outside_scope": 0,
             "by_application": {name:{'carriers_verified':0,'derived_images':0,'plaintext_candidate_rows':0}
                 for name in ('discord','snapchat','whatsapp','telegram','instagram','messenger')}}
    source_scanned = 0
    for rec in manifest["records"]:
        if len(found) >= max_images or source_scanned >= MAX_SOURCE_FILES:
            break
        if not isinstance(rec, dict):
            continue
        path = rec.get("source_path")
        if not isinstance(path, str) or not _app_path(path):
            continue
        suffix = PurePosixPath(path).suffix.lower()
        if path.endswith(("-wal", "-shm", "-journal")):
            continue
        source_scanned += 1
        stats["source_candidates_examined"] += 1
        classification = recovery_class(path)
        limit = MAX_VIDEO_CARRIER if suffix in {'.mp4','.m4v','.mov','.3gp','.webm','.mkv'} else MAX_CARRIER
        if type(rec.get("size_bytes")) is not int or rec["size_bytes"] > limit:
            stats["skipped_size"] += 1
            continue
        try:
            original, digest, size = _safe_original(run, root, manifest, rec, limit=limit)
        except (SourceError, OSError):
            stats["invalid_or_changed_carriers"] += 1
            continue
        stats["verified_carriers"] += 1
        app = package_for(path)
        if app:
            stats['by_application'][app]['carriers_verified'] += 1
        try:
            if suffix in DB_EXTS or original.name.lower() in {"cookies", "history", "web data"}:
                extracted = _scan_database(original, rec, digest, out, run, root,
                                           manifest, max_images-len(found), social_rows)
            else:
                extracted = _scan_file(original, rec, digest, size, out, max_images-len(found),social_rows)
        except (OSError, SourceError, ValueError):
            stats['unsupported_or_unreadable'] += 1
            continue
        if extracted:
            stats["files_with_images"] += 1
            if app:
                stats['by_application'][app]['derived_images'] += len(extracted)
            if classification == 'trash_retained': stats['trash_media_sources'] += 1
            if classification == 'thumbnail_cache': stats['thumbnail_sources'] += 1
        for entry in extracted:
            kind = entry['provenance']['extraction_method']
            if kind == 'video_first_keyframe': stats['video_frames'] += 1
            if kind == 'sqlite_freelist_carve': stats['sqlite_freelist_media'] += 1
            key = entry["source_path"]
            if key not in seen:
                found.append(entry)
                seen.add(key)
            else:
                existing = next(x for x in found if x["source_path"] == key)
                existing.setdefault("alternate_sources", []).append(entry["provenance"])
    # Perceptual matching covers both manifest originals and derived media,
    # otherwise a thumbnail would never match its original camera photograph.
    # This is bounded; exact-content SHA-256 matching works across the full run.
    originals = []
    for original in image_candidates(manifest):
        if len(originals) >= MAX_VISUAL_GROUPING:
            break
        if original.get('size_bytes',0) > MAX_BLOB:
            continue
        originals.append({'source_path':original['source_path'],
                          'sha256':original['sha256'],
                          'size_bytes':original['size_bytes'],
                          'source_kind':'original_manifest_image'})
    visual_samples = originals + [dict(item, source_kind='derived_image') for item in found[:MAX_VISUAL_GROUPING]]
    def _raw(item):
        try:
            if item.get('source_kind') == 'derived_image':
                candidate = safe_resolve(run, item['source_path'])
            else:
                matching = next((r for r in manifest['records']
                                 if isinstance(r,dict) and r.get('source_path') == item['source_path']),None)
                if matching is None: return None
                candidate,_,_ = _safe_original(run,root,manifest,matching,limit=MAX_BLOB)
            expected = (item['sha256'],item['size_bytes'])
            if sha256_bounded(candidate, MAX_BLOB) != expected:
                return None
            return candidate.read_bytes()
        except (SourceError,OSError):
            return None
    groups = group_similar(visual_samples, _raw)
    duplicate_groups = [g for g in groups if len(g['items']) >= 2]
    stats['visual_candidates_indexed'] = len(visual_samples)
    stats['visual_duplicate_groups'] = len(duplicate_groups)
    stats['visual_grouping_truncated'] = (sum(1 for _ in image_candidates(manifest)) > len(originals)
                                         or len(found) > MAX_VISUAL_GROUPING)
    _atomic_json(out / 'visual_groups.json', {
        'schema':1, 'groups':duplicate_groups,
        'indexed_members':visual_samples,
        'scope':'bounded perceptual visual grouping, not content identity',
        'truncated':stats['visual_grouping_truncated']})
    index = {"schema": 2, "manifest_sha256": _sha((run / "manifest.json").read_bytes()),
             "source_root": str(root) if root else None,
             "results": found, "stats": stats, "visual_duplicate_groups": duplicate_groups,
             "limitations": ["Only SHA-256-inventoried and accessible files are searched",
                             "Trash recovery is of still-present files, not raw deleted blocks",
                             "SQLite freelist media is possible residue, not proof of deletion",
                             "Encrypted/proprietary app media cannot be guaranteed",
                             "Video frames need ffmpeg installed and readable video bytes",
                             "Perceptual groups are similarity hints, not SHA-256 matches"]}
    social_path = out / 'social_artifact_candidates.jsonl'
    if social_path.is_symlink():
        raise DeepMediaError('Unsafe social artifact output')
    write_jsonl(social_path, social_rows)
    index['social_artifact_candidates_path'] = str(social_path)
    index['stats']['social_candidate_rows'] = len(social_rows)
    for row in social_rows:
        if row.get('app') in stats['by_application']:
            stats['by_application'][row['app']]['plaintext_candidate_rows'] += 1
    _atomic_json(out / "index.json", index)
    return index


def load_derived(run: Path, original_manifest: dict, root: Path | None) -> list[dict]:
    path = run / OUTPUT / "index.json"
    if not path.is_file() or path.is_symlink():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("manifest_sha256") != _sha((run / "manifest.json").read_bytes()):
        raise DeepMediaError("Derived media provenance manifest does not match this run")
    if data.get("source_root") != (str(root) if root else None):
        raise DeepMediaError("Derived media source root differs from current run")
    records = data.get("results")
    if not isinstance(records, list):
        raise DeepMediaError("Invalid derived media index")
    extracted = [r for r in records if isinstance(r, dict) and r.get("deep_media_derived") is True]
    # Raw carving is explicit and offline only. Imported results must be
    # linked to a verified raw-source SHA-256 before they enter Gemini.
    from .raw_recovery import load_raw_recovery
    raw_records = load_raw_recovery(run)
    by_path = {r['source_path']:r for r in extracted}
    for item in raw_records:
        if isinstance(item,dict) and item.get('deep_media_derived') is True:
            by_path.setdefault(item['source_path'],item)
    return list(by_path.values())


def resolve_derived(run: Path, record: dict):
    rel, digest, size = record.get("source_path"), record.get("sha256"), record.get("size_bytes")
    if not isinstance(rel, str) or not rel.startswith(OUTPUT + "/images/"):
        raise SourceError("Invalid derived image path")
    if not isinstance(digest, str) or not HEX64.fullmatch(digest):
        raise SourceError("Invalid derived SHA-256")
    if type(size) is not int or not 0 < size <= MAX_BLOB:
        raise SourceError("Invalid derived size")
    return safe_resolve(run, rel), digest.lower(), size


def main(argv=None):
    p = argparse.ArgumentParser(description="AURIX deep application-media discovery (no API calls)")
    p.add_argument("--run-dir", type=Path, required=True)
    p.add_argument("--evidence-root", type=Path)
    p.add_argument("--max-images", type=int, default=MAX_RECORDS)
    a = p.parse_args(argv)
    result = run_deep_media(run_dir=a.run_dir, evidence_root=a.evidence_root,
                            max_images=a.max_images)
    print(f"Deep app media: {len(result['results'])} images extracted; "
          f"{result['stats']['verified_carriers']} verified carriers")
    print(Path(a.run_dir) / OUTPUT / "index.json")


if __name__ == "__main__":
    main()
