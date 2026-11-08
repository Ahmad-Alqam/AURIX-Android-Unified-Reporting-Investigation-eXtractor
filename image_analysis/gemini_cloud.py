"""Conservative, FREE-tier-only Gemini vision transport and response validation.

The submitted image is a re-encoded JPEG with source metadata removed. No
source path, file metadata, case ID, or API key is placed in the model prompt.
Responses are unverified leads, never conclusions about the device owner.
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import math
import os
import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from PIL import Image, ImageOps, UnidentifiedImageError

MODEL = "gemini-3.5-flash-lite"  # pinned, no paid fallback
API_URL = f"https://generativelanguage.googleapis.com/v1beta/models/{MODEL}:generateContent"
MAX_SOURCE_BYTES = 20 * 1024 * 1024
MAX_PIXELS = 30_000_000
MAX_EDGE = 1024
MAX_RESPONSE_BYTES = 128 * 1024
CATEGORIES = frozenset(("handgun", "rifle", "firearm_generic", "knife", "grenade",
                        "explosive_device", "ammunition", "flag_or_emblem"))
SCENES = frozenset(("photo", "screenshot", "illustration", "icon_or_logo", "mixed", "unclear"))
PRESENCES = frozenset(("real_object_in_scene", "depiction_only", "uncertain"))
PROMPT = """Analyze the visual content of this image for a forensic *lead*, not a verdict.
Never infer criminal conduct, device ownership, or an actual person's possession.
Classify the scene as photo, screenshot, illustration, icon_or_logo, mixed, or unclear.
For handgun, rifle, firearm_generic, knife, grenade, explosive_device, ammunition,
and flag_or_emblem, report only visibly supported objects. A real weapon in a
camera photograph may be real_object_in_scene; weapons on posters, screens,
illustrations, stickers, memes, and logos are depiction_only, even if detailed.
Ordinary electronics, app graphics, coins, flags and symbols must not be forced
into suspicious categories. If nothing matches, return detections: [].
If uncertain use presence='uncertain'. Generic flags are not inherently extremist.
Return one JSON object with schema:
{"scene_type":"photo|screenshot|illustration|icon_or_logo|mixed|unclear",
 "detections":[{"category":"handgun|rifle|firearm_generic|knife|grenade|explosive_device|ammunition|flag_or_emblem",
 "presence":"real_object_in_scene|depiction_only|uncertain",
 "box_2d":[ymin,xmin,ymax,xmax],"why":"short visual basis"}],
 "notes":"uncertainty statement", "visible_text":["short exact visible text, if legible"]}
If no text can be read, use visible_text: []. Never invent unreadable text.
Text extraction is an unverified model transcription, NOT a forensic OCR guarantee.
box_2d: integer coordinates 0..1000 in [ymin,xmin,ymax,xmax] order.
Never invent bounding boxes, predictions, certainty scores or events.
"""
PROMPT_SHA256 = hashlib.sha256(PROMPT.encode("utf-8")).hexdigest()


class GeminiValidationError(Exception):
    pass


class GeminiAPIError(Exception):
    def __init__(self, message: str, *, status_code: int | None = None,
                 retry_after_seconds: float | None = None,
                 daily_quota_exhausted: bool = False):
        super().__init__(message)
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds
        self.daily_quota_exhausted = daily_quota_exhausted


def _retry_after_header(value: str | None) -> float | None:
    """Parse RFC Retry-After delta-seconds or HTTP date, without logging it."""
    if not value:
        return None
    try:
        seconds = float(value)
        if math.isfinite(seconds) and seconds >= 0:
            return seconds
    except (TypeError, ValueError):
        pass
    try:
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return max(0.0, (when - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _error_quota_hints(body: bytes) -> tuple[bool, float | None]:
    """Read bounded Google error details only for quota timing, never surface the text.

    Daily-quota hints and google.rpc.RetryInfo are not always present. When
    absent, retry conservatively with a hard upper bound at the stage level.
    """
    try:
        error = json.loads(body).get("error", {})
        if not isinstance(error, dict):
            return False, None
    except (ValueError, TypeError, AttributeError):
        return False, None
    details = error.get("details", [])
    if not isinstance(details, list):
        details = []
    quota_text = [str(error.get("message", ""))]
    retry_delay = None
    for detail in details[:12]:
        if not isinstance(detail, dict):
            continue
        # QuotaFailure may list several violated dimensions.
        for violation in detail.get("violations", []) if isinstance(detail.get("violations"), list) else []:
            if isinstance(violation, dict):
                quota_text.extend(str(violation.get(k, "")) for k in ("quotaId", "quotaMetric", "description"))
        delay = detail.get("retryDelay")
        if isinstance(delay, str):
            match = re.fullmatch(r"(\d+(?:\.\d+)?)s", delay.strip())
            if match:
                retry_delay = max(retry_delay or 0.0, float(match.group(1)))
    joined = " ".join(quota_text).lower()
    # Match Google's GenerateRequestsPerDayPerProjectPerModel-FreeTier quotaId
    # and textual descriptions without interpreting any image or prompt data.
    daily = bool(re.search(r"per[\s_-]*day|perday|daily[\s_-]*quota|requests[\s_-]*per[\s_-]*day|\brpd\b", joined))
    # Older responses include a human-readable 'Please retry in 38.5s'.
    if retry_delay is None:
        match = re.search(r"retry\s+in\s+(\d+(?:\.\d+)?)s", joined)
        if match:
            retry_delay = float(match.group(1))
    return daily, retry_delay


def source_to_jpeg(path: Path, *, expected_sha256: str | None = None, expected_size: int | None = None) -> tuple[bytes, tuple[int, int]]:
    """Bounded decode and derived-pixel JPEG without source metadata."""
    from PIL import Image as PilImage
    try:
        # The already-checked source path is still opened read-only, with size cap.
        with path.open("rb") as handle:
            raw = handle.read(MAX_SOURCE_BYTES + 1)
        if len(raw) > MAX_SOURCE_BYTES:
            raise GeminiValidationError("Image exceeds 20 MiB upload limit")
        if expected_size is not None and len(raw) != expected_size:
            raise GeminiValidationError("Source size changed before upload")
        if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise GeminiValidationError("Source SHA-256 changed before upload")
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except ImportError:
            pass
        with PilImage.open(io.BytesIO(raw)) as original:
            if original.width * original.height > MAX_PIXELS:
                raise GeminiValidationError("Image exceeds 30 MP processing limit")
            view = ImageOps.exif_transpose(original)
            view.load()
            if view.mode in ("RGBA", "LA") or (view.mode == "P" and "transparency" in view.info):
                rgba = view.convert("RGBA")
                canvas = PilImage.new("RGB", rgba.size, "white")
                canvas.paste(rgba, mask=rgba.getchannel("A"))
                view = canvas
            else:
                view = view.convert("RGB")
            view.thumbnail((MAX_EDGE, MAX_EDGE), PilImage.Resampling.LANCZOS)
            dims = view.size
            buf = io.BytesIO()
            view.save(buf, "JPEG", quality=84, optimize=True)
            return buf.getvalue(), dims
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise GeminiValidationError("Image cannot be decoded (" + type(exc).__name__ + ")") from None


def _box(value: Any) -> list[float | int] | None:
    if not isinstance(value, list) or len(value) != 4:
        return None
    if not all(type(x) in (int, float) and math.isfinite(x) and 0 <= x <= 1000 for x in value):
        return None
    if value[0] >= value[2] or value[1] >= value[3]:
        return None
    return value


def validate_prediction(result: Any) -> dict:
    if not isinstance(result, dict) or result.get("scene_type") not in SCENES:
        raise GeminiValidationError("Invalid model JSON scene_type")
    detections = result.get("detections")
    if not isinstance(detections, list) or len(detections) > 20:
        raise GeminiValidationError("Invalid model JSON detections")
    safe = []
    for item in detections:
        if not isinstance(item, dict) or item.get("category") not in CATEGORIES or item.get("presence") not in PRESENCES:
            raise GeminiValidationError("Invalid category or presence")
        raw_box = item.get("box_2d")
        box = _box(raw_box)
        safe.append({
            "category": item["category"], "presence": item["presence"],
            "box_2d": box,
            "localization_status": ("valid" if box is not None else
                                    "missing_model_box" if raw_box is None else "invalid_model_box"),
            "why": str(item.get("why", ""))[:220],
        })
    raw_text = result.get("visible_text", [])
    if not isinstance(raw_text, list):
        raw_text = []
    texts = [item[:160] for item in raw_text[:25] if isinstance(item, str)]
    return {"scene_type": result["scene_type"], "detections": safe,
            "notes": str(result.get("notes", ""))[:300], "visible_text": texts}


def infer(jpeg: bytes, key: str, *, timeout: int = 120) -> dict:
    """One image call. No retry or fallback within this function."""
    payload = {
        "contents": [{"role": "user", "parts": [
            {"text": PROMPT},
            {"inline_data": {"mime_type": "image/jpeg", "data": base64.b64encode(jpeg).decode("ascii")}},
        ]}],
        "generationConfig": {
            "responseMimeType": "application/json",
            "thinkingConfig": {"thinkingLevel": "low"},
            "maxOutputTokens": 1200,
        },
    }
    request = urllib.request.Request(
        API_URL, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", "x-goog-api-key": key},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
    except urllib.error.HTTPError as exc:
        # The error payload is capped and used only for quota classification;
        # never log/return it because provider text is untrusted and may echo data.
        retry_after = None
        daily_quota = False
        if exc.code in (429, 503):
            header_value = exc.headers.get("Retry-After") if exc.headers else None
            retry_after = _retry_after_header(header_value)
            daily_quota, detail_retry = _error_quota_hints(exc.read(16 * 1024))
            if detail_retry is not None:
                retry_after = max(retry_after or 0.0, detail_retry)
        exc.close()
        raise GeminiAPIError(f"Gemini HTTP {exc.code}", status_code=exc.code,
                             retry_after_seconds=retry_after,
                             daily_quota_exhausted=daily_quota) from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise GeminiAPIError("Gemini network error (" + type(exc).__name__ + ")") from None
    if len(body) > MAX_RESPONSE_BYTES:
        raise GeminiAPIError("Gemini response exceeded size cap")
    try:
        envelope = json.loads(body)
        parts = envelope["candidates"][0]["content"]["parts"]
        output = json.loads("".join(part.get("text", "") for part in parts))
    except (ValueError, TypeError, KeyError, IndexError):
        raise GeminiValidationError("Gemini returned unreadable structured JSON") from None
    return validate_prediction(output)


def load_configuration(project_root: Path) -> dict:
    """Environment overrides local .env; no network calls and no secret logging."""
    try:
        from dotenv import load_dotenv
    except ImportError as exc:
        raise GeminiValidationError("Install dependencies: py -3.14 -m pip install -r requirements-gemini.txt") from exc
    load_dotenv(project_root / ".env", override=False)

    def boolean(name: str) -> bool:
        return os.getenv(name, "false").strip().lower() == "true"

    def numeric(name: str, default: int, low: int, high: int) -> int:
        raw = os.getenv(name, str(default))
        try:
            value = int(raw)
        except ValueError:
            raise GeminiValidationError(f"{name} must be a number") from None
        if not low <= value <= high:
            raise GeminiValidationError(f"{name} must be between {low} and {high}")
        return value

    # No alternative model can be selected silently or accidentally.
    if os.getenv("GEMINI_MODEL", MODEL).strip() != MODEL:
        raise GeminiValidationError(f"Only {MODEL} is supported by this free-tier integration")
    return {
        "model": MODEL,
        "key": os.getenv("GEMINI_API_KEY", "").strip(),
        "enabled": boolean("AURIX_CLOUD_ENABLED"),
        "authorized": boolean("AURIX_CLOUD_UPLOAD_AUTHORIZED"),
        "free_confirmed": boolean("AURIX_FREE_TIER_CONFIRMED"),
        # No fixed inter-request spacing or image-count cap. Retry waits occur
        # only after recoverable HTTP 429/503 responses, never after success.
        # Daily quota exhaustion still stops without auto-rolling into tomorrow.
        "timeout": numeric("AURIX_GEMINI_TIMEOUT_SECONDS", 120, 10, 180),
        "max_retries": numeric("AURIX_GEMINI_MAX_RETRIES", 3, 0, 6),
        "retry_base_seconds": numeric("AURIX_GEMINI_RETRY_BASE_SECONDS", 15, 1, 60),
        "retry_max_delay_seconds": numeric("AURIX_GEMINI_RETRY_MAX_DELAY_SECONDS", 120, 5, 600),
    }


def require_upload_authorization(config: dict) -> None:
    if not config["enabled"] or not config["authorized"] or not config["free_confirmed"]:
        raise GeminiValidationError(
            "Cloud analysis requires AURIX_CLOUD_ENABLED=true, "
            "AURIX_CLOUD_UPLOAD_AUTHORIZED=true, and AURIX_FREE_TIER_CONFIRMED=true in .env"
        )
    if not config["key"]:
        raise GeminiValidationError("GEMINI_API_KEY is missing; add it to local .env")
