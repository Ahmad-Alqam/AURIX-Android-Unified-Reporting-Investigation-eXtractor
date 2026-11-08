"""Cloud image-analysis stage for AURIX. Resume without repeating ALEAPP.

The acquisition manifest is the sole source inventory. Per-file results are
SQLite transactions (synchronous=FULL), then exported to a derived JSONL and
an HTML results gallery. Every attempted upload is restricted to authorized,
SHA-256-baseline-matching files. Cloud responses are unverified leads.
"""
from __future__ import annotations

from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import html
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time

from .gemini_cloud import (
    MODEL, PROMPT_SHA256, GeminiValidationError, GeminiAPIError,
    infer, load_configuration, require_upload_authorization, source_to_jpeg,
    MAX_SOURCE_BYTES,
)
from .deep_media import (run_deep_media, load_derived, resolve_derived, DeepMediaError)
from .source import (
    SourceError, image_candidates, locate_run, load_manifest, resolve_image,
    sha256_bounded,
)

OUTPUT_NAME = "image-auto-gemini"
STATUS_NAME = "image-auto-gemini-status.json"
SCHEMA = "aurix_gemini_image_stage_v1"
GALLERY_MAX = 150


class GeminiStageError(RuntimeError):
    pass


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def _atomic_json(path: Path, data: dict) -> None:
    fd, name = tempfile.mkstemp(prefix=".gemini-", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, indent=2, ensure_ascii=False, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def _hash(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _init_db(con: sqlite3.Connection) -> None:
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA synchronous=FULL")
    con.execute("CREATE TABLE IF NOT EXISTS config (name TEXT PRIMARY KEY, value TEXT NOT NULL)")
    con.execute("""CREATE TABLE IF NOT EXISTS findings (
        source_path TEXT PRIMARY KEY, sha256 TEXT, status TEXT NOT NULL,
        result_json TEXT NOT NULL, updated_at TEXT NOT NULL
    )""")
    con.execute("""CREATE TABLE IF NOT EXISTS inference_cache (
        sha256 TEXT PRIMARY KEY, prediction_json TEXT NOT NULL,
        jpeg_sha256 TEXT NOT NULL, elapsed_seconds REAL NOT NULL
    )""")
    con.commit()


def _ensure_config(con, *, manifest_hash: str, root: Path | None) -> None:
    expected = {"schema": SCHEMA, "model": MODEL, "prompt_sha256": PROMPT_SHA256,
                "manifest_sha256": manifest_hash, "source_root": str(root) if root else ""}
    saved = dict(con.execute("SELECT name,value FROM config"))
    if saved and saved != expected:
        raise GeminiStageError("Existing Gemini stage has a different manifest/model/prompt/source root")
    if not saved:
        with con:
            con.executemany("INSERT INTO config (name,value) VALUES (?,?)", expected.items())


def _priority(record: dict) -> tuple[int, int, str]:
    """Deterministic, path-based forensic triage; never excludes images.

    Only a user-media download directory counts as high priority. In
    particular, an app-private ``files/download/.../drawable`` directory is
    NOT user media. Sizes help order candidates within tiers, but they are not
    evidence of content type or relevance.
    """
    path = str(record.get("source_path", "")).casefold().replace("\\", "/")
    parts = path.split("/")
    basename = parts[-1] if parts else ""
    source_size = record.get("size_bytes", 0)
    if type(source_size) is not int or source_size < 0:
        source_size = 0
    # Direct storage collections / common Android media roots.
    media_root = (
        path.startswith(("media/0/", "data/media/0/", "sdcard/", "storage/emulated/0/"))
        or "/media/0/" in path
    )
    thumbnail = any(name in parts for name in ("thumbnails", ".thumbnails", "previews", "preview"))
    app_asset = (
        any(name in parts for name in ("drawable", "mipmap", "app_textures", "skins", "emoji", "sticker", "stickers", "assets", "res"))
        or basename.startswith(("ic_", "icon_", "emoji_", "logo_"))
    )
    if media_root and not thumbnail and any(name in parts for name in ("dcim", "camera", "pictures", "download", "downloads")):
        tier = 0
    elif app_asset and not media_root:
        tier = 4
    elif thumbnail:
        tier = 2  # Derived thumbnail is lower priority than its original
    elif media_root or ("files" in parts and any(name in parts for name in ("camera", "photos", "pictures", "images", "media"))):
        tier = 1
    elif "cache" in parts or "tmp_images" in parts:
        tier = 2
    else:
        tier = 3
    return tier, -min(source_size, 10_000_000), path


def _put(con, *, source_path: str, digest: str | None, status: str, data: dict) -> None:
    payload = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    with con:
        con.execute("""INSERT INTO findings (source_path,sha256,status,result_json,updated_at)
            VALUES (?,?,?,?,?) ON CONFLICT(source_path) DO UPDATE SET
            sha256=excluded.sha256, status=excluded.status,
            result_json=excluded.result_json, updated_at=excluded.updated_at""",
            (source_path, digest, status, payload, _utc()))


def _all_results(con) -> list[dict]:
    return [json.loads(row[0]) for row in
            con.execute("SELECT result_json FROM findings ORDER BY source_path")]


def _write_jsonl(path: Path, records: list[dict]) -> None:
    tmp = path.with_name("." + path.name + ".tmp")
    try:
        with tmp.open("w", encoding="utf-8", newline="\n") as f:
            for record in records:
                f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _resolve_stage_image(run: Path, root: Path | None, manifest: dict, item: dict):
    if item.get("deep_media_derived") is True:
        return resolve_derived(run, item)
    return resolve_image(run, root, manifest, item)


def _gallery(run: Path, root: Path | None, manifest: dict, records: list[dict], output: Path) -> None:
    """Rebuild an offline searchable gallery without inference or evidence changes."""
    gallery = output / "gallery"
    if gallery.is_symlink():
        raise GeminiStageError("Refusing linked gallery directory")
    gallery.mkdir(exist_ok=True)
    pictures = gallery / "previews"
    if pictures.is_symlink():
        raise GeminiStageError("Refusing linked preview directory")
    pictures.mkdir(exist_ok=True)
    inventory = {item.get("source_path"): item for item in image_candidates(manifest)}

    def significance(r: dict) -> tuple[int, str]:
        ds = (r.get("prediction") or {}).get("detections") or []
        if any(d.get("presence") == "real_object_in_scene" for d in ds):
            return (0, str(r["source_path"]))
        if any(d.get("presence") == "uncertain" for d in ds):
            return (1, str(r["source_path"]))
        if ds:
            return (2, str(r["source_path"]))
        return (3, str(r["source_path"]))

    show = [r for r in records if r.get("status") in ("completed", "reused")]
    show.sort(key=significance)
    total_saved = len(records)
    total_candidates = len(inventory)
    reused = sum(r.get("status") == "reused" for r in records)
    physical = sum(any(d.get("presence") == "real_object_in_scene"
                       for d in (r.get("prediction") or {}).get("detections", [])) for r in show)
    cards = []
    for idx, r in enumerate(show[:GALLERY_MAX], 1):
        rel = r["source_path"]
        pred = r.get("prediction") or {}
        image_html = '<div class="placeholder">Preview unavailable</div>'
        item = inventory.get(rel)
        if item is not None:
            try:
                source, sha, size = _resolve_stage_image(run, root, manifest, item)
                if size <= MAX_SOURCE_BYTES:
                    computed, checked = sha256_bounded(source, MAX_SOURCE_BYTES)
                    if (computed, checked) == (sha, size):
                        jpeg, dims = source_to_jpeg(source, expected_sha256=sha,
                                                    expected_size=size)
                        from PIL import Image, ImageDraw
                        import io
                        im = Image.open(io.BytesIO(jpeg))
                        draw = ImageDraw.Draw(im)
                        for d in pred.get("detections", []):
                            box = d.get("box_2d")
                            if box:
                                y1, x1, y2, x2 = box
                                draw.rectangle((x1/1000*im.width, y1/1000*im.height,
                                                x2/1000*im.width, y2/1000*im.height),
                                               outline="red", width=3)
                        image_name = f"image_{idx:03d}.jpg"
                        im.save(pictures / image_name, format="JPEG", quality=82)
                        image_html = f'<img loading="lazy" src="previews/{image_name}" alt="Derived image preview">'
            except (SourceError, GeminiValidationError, OSError, ValueError):
                pass
        ds = pred.get("detections", [])
        details = "".join(
            "<li>" + html.escape(str(d.get("category", "unknown")))
            + " — " + html.escape(str(d.get("presence", "uncertain")))
            + (" (no reliable box)" if d.get("localization_status") != "valid" else "")
            + "</li>" for d in ds
        ) or "<li>No model target reported</li>"
        provenance = r.get("derived_provenance")
        parent_panel = ("<p class='subtle'>Derived from: "
                        + html.escape(str(provenance.get("parent_source_path", "")))
                        + " (" + html.escape(str(provenance.get("extraction_method", ""))) + ")</p>") \
                       if isinstance(provenance, dict) else ""
        text_items = pred.get("visible_text", [])
        text_panel = ("<p>Model-transcribed text (unverified): "
                      + html.escape(" | ".join(text_items[:5])) + "</p>") if text_items else ""
        scene = str(pred.get("scene_type", "unknown"))
        categories = " ".join(str(d.get("category", "")) for d in ds)
        presences = " ".join(str(d.get("presence", "")) for d in ds) if ds else "none"
        # Escape all untrusted model and source strings for HTML attributes/text.
        cards.append('<article data-scene="' + html.escape(scene, quote=True)
                     + '" data-categories="' + html.escape(categories, quote=True)
                     + '" data-presences="' + html.escape(presences, quote=True)
                     + '" data-search="' + html.escape((rel + ' ' + categories + ' ' + scene).lower(), quote=True) + '">'
                     + image_html + '<div class="info"><b>' + html.escape(scene)
                     + '</b><ul>' + details + '</ul>' + parent_panel + text_panel
                     + '<small>' + html.escape(rel) + '</small>'
                     + '<p class="subtle">SHA-256: ' + html.escape(str(r.get("source_sha256", "")))
                     + ' | ' + html.escape(str(r.get("status", ""))) + '</p></div></article>')
    document = ("""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>AURIX Gemini Image Results</title>
<style>body{background:#14181e;color:#eee;font-family:system-ui;margin:24px}h1{margin-bottom:4px}
.note{color:#f1c978}.subtle{color:#aab4c0}.stats{display:flex;gap:20px;flex-wrap:wrap;margin:15px 0}
.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin:16px 0}input,select{padding:9px;background:#262f3a;color:#fff;border:1px solid #566271;border-radius:6px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:15px}
article{background:#242a32;border-radius:12px;overflow:hidden}img,.placeholder{width:100%;height:250px;object-fit:contain;background:#0e1115}
.placeholder{display:flex;align-items:center;justify-content:center}.info{padding:12px}small{word-break:break-all;color:#b1bbc8}
ul{padding-left:21px}a{color:#9bc5ff}</style></head><body><h1>AURIX — Gemini Image Results</h1>
<p class="note">UNVERIFIED machine-generated leads. A depiction is not a physical object or proof of user action.</p>"""
                + f'<div class="stats"><span>Saved: <b>{total_saved:,}</b> / {total_candidates:,}</span>'
                + f'<span>Remaining: <b>{max(0,total_candidates-total_saved):,}</b></span>'
                + f'<span>SHA-256 cache reuse: <b>{reused:,}</b></span>'
                + f'<span>Unverified physical claims: <b>{physical:,}</b></span></div>'
                + f'<p>Showing up to {GALLERY_MAX} image previews (model findings first); '
                + '<a href="../findings.jsonl">all machine-generated findings</a> cover the saved set.</p>'
                + """<div class="toolbar"><input id="search" placeholder="Search source or category" aria-label="Search images">
<select id="scene"><option value="">All scenes</option><option>photo</option><option>screenshot</option><option>illustration</option><option>icon_or_logo</option><option>mixed</option><option>unclear</option></select>
<select id="presence"><option value="">All findings</option><option value="real_object_in_scene">Unverified physical claims</option><option value="depiction_only">Depictions</option><option value="uncertain">Uncertain</option><option value="none">No detection</option></select>
<span id="visibleCount" class="subtle"></span></div><section class="grid" id="grid">"""
                + "\n".join(cards) + """</section><script>
const cards=[...document.querySelectorAll('#grid article')];
const search=document.getElementById('search'), scene=document.getElementById('scene'), presence=document.getElementById('presence');
function filter(){const term=search.value.toLowerCase().trim();let shown=0;
for(const card of cards){const ok=(!term||card.dataset.search.includes(term))&&(!scene.value||card.dataset.scene===scene.value)&&(!presence.value||card.dataset.presences.split(' ').includes(presence.value));
card.hidden=!ok;if(ok)shown++}document.getElementById('visibleCount').textContent=shown+' previews shown';}
search.addEventListener('input',filter);scene.addEventListener('change',filter);presence.addEventListener('change',filter);filter();
</script></body></html>""")
    tmp = gallery / "index.html.tmp"
    tmp.write_text(document, encoding="utf-8")
    os.replace(tmp, gallery / "index.html")


def _summarize(con, *, total: int, status: str, session_requests: int) -> dict:
    stats = Counter(dict(con.execute("SELECT status,COUNT(*) FROM findings GROUP BY status")))
    records = _all_results(con)
    scenes = Counter()
    detection_types = Counter()
    for row in records:
        pred = row.get("prediction")
        if isinstance(pred, dict):
            scenes[pred.get("scene_type", "unknown")] += 1
            for detection in pred.get("detections", []):
                detection_types[detection.get("presence", "uncertain")] += 1
    priority_tiers = Counter("P" + str(_priority({"source_path": row.get("source_path", "")})[0])
                             for row in records)
    return {"schema": SCHEMA, "model": MODEL, "status": status,
            "processed_priority_tiers": dict(priority_tiers),
            "image_candidates": total, "processed_records": len(records),
            "remaining_records": max(0, total - len(records)),
            "statuses": dict(stats), "scenes": dict(scenes),
            "detection_presences": dict(detection_types),
            "api_requests_this_session": session_requests,
            "verified_accuracy": False,
            "limitations": [
                "Model output is an unverified lead, not a forensic identification",
                "No ground-truth accuracy, precision or recall is calculated",
                "Cloud project billing status cannot be verified locally",
                "Only manifest-candidate SHA-256 baselines are checked; not a full filesystem snapshot",
            ], "updated_at_utc": _utc()}


def _save_outputs(run, output, status_path, manifest, root, con, status, session_requests, total):
    records = _all_results(con)
    _write_jsonl(output / "findings.jsonl", records)
    summary = _summarize(con, total=total, status=status, session_requests=session_requests)
    _atomic_json(output / "summary.json", summary)
    _gallery(run, root, manifest, records, output)
    provenance = {"schema": SCHEMA, "model": MODEL, "prompt_sha256": PROMPT_SHA256,
                  "manifest_sha256": _hash(run / "manifest.json"),
                  "findings_sha256": _hash(output / "findings.jsonl"),
                  "summary_sha256": _hash(output / "summary.json"),
                  "verified_model_accuracy": False, "updated_at_utc": _utc()}
    _atomic_json(output / "provenance.json", provenance)
    _atomic_json(status_path, summary)
    return {**summary, "output_names": {"cloud": OUTPUT_NAME},
            "gallery": str(output / "gallery" / "index.html")}


def _infer_with_backoff(jpeg: bytes, key: str, *, timeout: int,
                        max_retries: int = 3, base_seconds: int = 15,
                        max_delay_seconds: int = 120,
                        count_request=None) -> dict:
    """Bounded retry only for transient 429/503, honoring provider delay.

    Daily quota errors and excessive Retry-After values are not retried.
    Ctrl+C during a wait is intentionally not swallowed by this function.
    """
    for retry in range(max_retries + 1):
        if count_request is not None:
            count_request()
        try:
            return infer(jpeg, key, timeout=timeout)
        except GeminiAPIError as exc:
            if exc.status_code not in (429, 503):
                raise
            if exc.status_code == 429 and exc.daily_quota_exhausted:
                print("  DAILY FREE-TIER QUOTA exhausted: stopping; resume after reset", flush=True)
                raise
            if retry >= max_retries:
                print(f"  Gemini HTTP {exc.status_code}: retry limit reached", flush=True)
                raise
            # Respect Retry-After/RetryInfo. Do not retry sooner than provider asks.
            delay = min(float(max_delay_seconds), float(base_seconds) * 2**retry)
            if exc.retry_after_seconds is not None:
                if exc.retry_after_seconds > max_delay_seconds:
                    print("  Provider retry delay exceeds configured safe wait; stopping", flush=True)
                    raise
                delay = max(delay, exc.retry_after_seconds)
            print(f"  Gemini HTTP {exc.status_code}; retry {retry + 1}/{max_retries} "
                  f"in {delay:.1f}s (saved results unchanged)", flush=True)
            time.sleep(delay)
    raise AssertionError("unreachable")


def run_gemini_stage(*, run_dir: Path, evidence_root: Path | None = None,
                     report_only: bool = False, config: dict | None = None) -> dict:
    """Main-process entrypoint. Ctrl+C is a normal, resumable stop."""
    run = locate_run(run_dir)
    manifest = load_manifest(run)
    root = Path(evidence_root).expanduser().resolve(strict=True) if evidence_root is not None else None
    if manifest["source_type"] == "imported_directory" and root is None:
        raise GeminiStageError("Provide original Android extraction path for cloud image processing")
    if manifest["source_type"] == "rooted_usb" and root is not None:
        raise GeminiStageError("USB image processing uses only AURIX collected files")
    output = run / OUTPUT_NAME
    if output.is_symlink() or (output.exists() and not output.is_dir()):
        raise GeminiStageError("Refusing unsafe Gemini output directory")
    output.mkdir(exist_ok=True)
    status_path = run / STATUS_NAME
    if status_path.is_symlink():
        raise GeminiStageError("Refusing linked Gemini status")
    conf = None if report_only else (config if config is not None else load_configuration(Path(__file__).resolve().parent.parent))
    if not report_only:
        require_upload_authorization(conf)
    # Deep extraction is local and source-hash bounded. It never uploads data.
    # In report-only mode do not discover new evidence, only show saved records.
    try:
        if not report_only:
            deep_report = run_deep_media(run_dir=run, evidence_root=root)
            print(f"Deep application-media discovery: {len(deep_report['results'])} unique derived image(s)", flush=True)
        derived = load_derived(run, manifest, root)
    except (DeepMediaError, SourceError, OSError, ValueError) as exc:
        raise GeminiStageError(f"Deep media inventory error: {exc}") from exc
    display_manifest = dict(manifest)
    display_manifest["records"] = list(manifest["records"]) + derived
    all_images = list(image_candidates(display_manifest))
    all_images.sort(key=_priority)
    with closing(sqlite3.connect(output / "results.db", timeout=30)) as con:
        _init_db(con)
        _ensure_config(con, manifest_hash=_hash(run / "manifest.json"), root=root)
        if report_only:
            if not status_path.is_file():
                raise GeminiStageError("No saved Gemini image stage exists for this run")
            old = json.loads(status_path.read_text(encoding="utf-8"))
            current_status = old.get("status", "paused_incomplete")
            result = _save_outputs(run, output, status_path, display_manifest, root, con,
                                   current_status, 0, len(all_images))
            print("Gemini results gallery:", result["gallery"], flush=True)
            return result
        completed = set(row[0] for row in con.execute(
            "SELECT source_path FROM findings WHERE status != 'invalid_model_response'"))
        session_requests = 0
        def count_request():
            nonlocal session_requests
            session_requests += 1
        status = "completed"
        print(f"Starting {MODEL}: {len(all_images)} manifest image candidates; "
              f"{len(completed)} records already saved", flush=True)
        print("FREE-TIER ONLY; no alternative model. Press Ctrl+C to save and view partial results.", flush=True)
        try:
            for i, item in enumerate(all_images, 1):
                rel = item["source_path"]
                if rel in completed:
                    continue
                expected_hash = None
                try:
                    image_path, expected_hash, expected_size = _resolve_stage_image(run, root, display_manifest, item)
                    if expected_size > MAX_SOURCE_BYTES:
                        _put(con, source_path=rel, digest=expected_hash, status="skipped_size",
                             data={"source_path": rel, "source_sha256": expected_hash,
                                   "status": "skipped_size", "reason": "image_exceeds_20_mib"})
                        continue
                    actual_hash, actual_size = sha256_bounded(image_path, MAX_SOURCE_BYTES)
                    if (actual_hash, actual_size) != (expected_hash, expected_size):
                        raise SourceError("Source content differs from original SHA-256 baseline")
                    cached = con.execute("SELECT prediction_json,jpeg_sha256,elapsed_seconds "
                                         "FROM inference_cache WHERE sha256=?", (expected_hash,)).fetchone()
                    if cached:
                        _put(con, source_path=rel, digest=expected_hash, status="reused",
                             data={"source_path": rel, "source_sha256": expected_hash,
                                   "status": "reused", "model": MODEL,
                                   "prediction": json.loads(cached[0]),
                                   "uploaded_jpeg_sha256": cached[1],
                                   "api_seconds": 0.0, "cached_from_sha256": expected_hash,
                                   "derived_provenance": item.get("provenance") if item.get("deep_media_derived") else None})
                        print(f"[IMAGE {i}/{len(all_images)}] REUSED {rel}", flush=True)
                        continue
                    jpeg, dimensions = source_to_jpeg(
                        image_path, expected_sha256=expected_hash, expected_size=expected_size)
                except (SourceError, GeminiValidationError, OSError, ValueError) as exc:
                    # Never upload a file that changed after acquisition. A true
                    # baseline mismatch is an integrity event, not a decoding miss.
                    mismatch = ("SHA-256" in str(exc) or "Source size changed" in str(exc))
                    if mismatch:
                        _put(con, source_path=rel, digest=expected_hash, status="integrity_mismatch",
                             data={"source_path": rel, "source_sha256": expected_hash,
                                   "status": "integrity_mismatch", "reason": "source_baseline_mismatch"})
                        status = "paused_integrity_error"
                        print("  STOPPED: source integrity baseline mismatch; no upload", flush=True)
                        break
                    reason = type(exc).__name__ if not isinstance(exc, GeminiValidationError) else str(exc)[:100]
                    _put(con, source_path=rel, digest=expected_hash, status="not_analyzable",
                         data={"source_path": rel, "source_sha256": expected_hash,
                               "status": "not_analyzable", "reason": reason})
                    continue
                print(f"[IMAGE {i}/{len(all_images)}] Gemini analyzing: {rel}", flush=True)
                started = time.monotonic()
                try:
                    prediction = _infer_with_backoff(
                        jpeg, conf["key"], timeout=conf["timeout"],
                        max_retries=conf.get("max_retries", 3),
                        base_seconds=conf.get("retry_base_seconds", 15),
                        max_delay_seconds=conf.get("retry_max_delay_seconds", 120),
                        count_request=count_request,
                    )
                except GeminiValidationError as exc:
                    _put(con, source_path=rel, digest=expected_hash, status="invalid_model_response",
                         data={"source_path": rel, "source_sha256": expected_hash,
                               "status": "invalid_model_response", "reason": str(exc)[:120]})
                    print("  INVALID model response; saved and continuing", flush=True)
                    continue
                except GeminiAPIError as exc:
                    print(f"  STOPPED: {exc}; previous results preserved", flush=True)
                    status = "paused_api_error"
                    break
                elapsed = round(time.monotonic() - started, 2)
                jpeg_sha = hashlib.sha256(jpeg).hexdigest()
                with con:
                    con.execute("INSERT OR REPLACE INTO inference_cache VALUES (?,?,?,?)",
                                (expected_hash, json.dumps(prediction, separators=(",", ":")), jpeg_sha, elapsed))
                    con.execute("""INSERT INTO findings (source_path,sha256,status,result_json,updated_at)
                        VALUES (?,?,?,?,?) ON CONFLICT(source_path) DO UPDATE SET
                        sha256=excluded.sha256, status=excluded.status,
                        result_json=excluded.result_json, updated_at=excluded.updated_at""",
                        (rel, expected_hash, "completed",
                        json.dumps({"source_path": rel, "source_sha256": expected_hash,
                                    "status": "completed", "model": MODEL,
                                    "prediction": prediction, "api_seconds": elapsed,
                                    "uploaded_jpeg_sha256": jpeg_sha,
                                    "uploaded_pixels": list(dimensions),
                                    "derived_provenance": item.get("provenance") if item.get("deep_media_derived") else None},
                                   separators=(",", ":"), ensure_ascii=False), _utc()))
                print("  SAVED: " + prediction["scene_type"] + ", "
                      + str(len(prediction["detections"])) + " detection(s)", flush=True)
        except KeyboardInterrupt:
            status = "interrupted"
            print("\nCtrl+C received. Saving partial Gemini results and results gallery...", flush=True)
        if status == "completed":
            remaining = len(all_images) - con.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
            if remaining > 0:
                status = "paused_incomplete"
            elif con.execute("SELECT 1 FROM findings WHERE status NOT IN ('completed','reused') LIMIT 1").fetchone():
                status = "completed_with_partial_analysis"
        result = _save_outputs(run, output, status_path, display_manifest, root, con,
                               status, session_requests, len(all_images))
        print("Gemini Image Analysis:", status, "| records saved:", result["processed_records"], flush=True)
        print("Gemini findings:", output / "findings.jsonl", flush=True)
        print("Gemini gallery:", result["gallery"], flush=True)
        return result
