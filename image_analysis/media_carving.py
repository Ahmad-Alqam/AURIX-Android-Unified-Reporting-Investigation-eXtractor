"""Validated image-stream carving, local video thumbnails, and perceptual grouping.

Derived content only.  Never modifies original evidence, never downloads URLs,
never attempts decryption.  Carving proves recognizable bytes, not that a file
was deleted or that a given app created it.
"""
from __future__ import annotations

import hashlib
import io
import math
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

MAX_MEDIA_BYTES = 20 * 1024 * 1024
MAX_SEARCH_BYTES = 96 * 1024 * 1024
MAX_HITS_PER_CARRIER = 32
MAX_PIXELS = 30_000_000


def _image_extension(buf: bytes) -> str | None:
    if buf.startswith(b'\xff\xd8\xff'): return 'jpg'
    if buf.startswith(b'\x89PNG\r\n\x1a\n'): return 'png'
    if buf.startswith((b'GIF87a', b'GIF89a')): return 'gif'
    if len(buf) >= 12 and buf[:4] == b'RIFF' and buf[8:12] == b'WEBP': return 'webp'
    if len(buf) >= 14 and buf[:2] == b'BM': return 'bmp'
    # HEIC/AVIF require a Pillow HEIF decoder (optional pillow-heif).
    if len(buf) >= 16 and buf[4:8] == b'ftyp':
        brands = buf[8:32]
        if any(brand in brands for brand in (b'heic',b'heix',b'hevc',b'mif1',b'msf1')):
            return 'heic'
        if b'avif' in brands or b'avis' in brands: return 'avif'
    return None


def image_valid(buf: bytes) -> str | None:
    """Only accept fully decodable images, bounded to prevent image bombs."""
    kind = _image_extension(buf)
    if not kind or not 0 < len(buf) <= MAX_MEDIA_BYTES:
        return None
    try:
        from PIL import Image
        try:
            import pillow_heif
            pillow_heif.register_heif_opener()
        except ImportError:
            pass
        Image.MAX_IMAGE_PIXELS = MAX_PIXELS
        with Image.open(io.BytesIO(buf)) as im:
            if im.width <= 0 or im.height <= 0 or im.width * im.height > MAX_PIXELS:
                return None
            im.verify()
        return kind
    except (Exception):
        return None


def _png_end(data: bytes, at: int) -> int | None:
    pos = at + 8
    while pos + 12 <= len(data) and pos - at <= MAX_MEDIA_BYTES:
        n = int.from_bytes(data[pos:pos+4], 'big')
        if n > MAX_MEDIA_BYTES or pos + n + 12 > len(data): return None
        chunk = data[pos+4:pos+8]
        pos += n + 12
        if chunk == b'IEND' and n == 0:
            return pos
    return None


def _webp_end(data: bytes, at: int) -> int | None:
    if at + 12 > len(data): return None
    n = int.from_bytes(data[at+4:at+8], 'little') + 8
    if 12 <= n <= MAX_MEDIA_BYTES and at + n <= len(data): return at + n
    return None


def _bmp_end(data: bytes, at: int) -> int | None:
    if at + 14 > len(data): return None
    n = int.from_bytes(data[at+2:at+6], 'little')
    if 26 <= n <= MAX_MEDIA_BYTES and at+n <= len(data): return at+n
    return None


def carve_images(data: bytes, *, embedded_only: bool = False, max_hits: int = MAX_HITS_PER_CARRIER):
    """Yield (image_bytes, byte_offset, method).

    Parse length-delimited images rather than splitting at arbitrary signatures.
    JPEG ends at EOI and is always independently verified by Pillow.  No result
    is emitted for incomplete/truncated data; no source file is modified.
    """
    data = data[:MAX_SEARCH_BYTES]
    if not 0 < max_hits <= MAX_HITS_PER_CARRIER:
        raise ValueError('Invalid media carving limit')
    signatures = ((b'\xff\xd8\xff','jpg'), (b'\x89PNG\r\n\x1a\n','png'),
                  (b'RIFF','webp'), (b'GIF89a','gif'), (b'GIF87a','gif'), (b'BM','bmp'))
    candidates = []
    for signature, kind in signatures:
        cursor = 0
        while True:
            at = data.find(signature, cursor)
            if at < 0: break
            candidates.append((at, kind))
            cursor = at + len(signature)
            if len(candidates) > 10000: break
    emitted = 0
    covered_until = 0
    for at, kind in sorted(candidates):
        if emitted >= max_hits: break
        if at < covered_until: continue
        if embedded_only and at == 0: continue
        if kind == 'webp' and data[at+8:at+12] != b'WEBP': continue
        end = None
        if kind == 'jpg':
            # JPEG EOI is context-dependent; try successive markers, validate.
            probe = at + 3
            while probe < min(len(data), at + MAX_MEDIA_BYTES):
                idx = data.find(b'\xff\xd9', probe, min(len(data), at + MAX_MEDIA_BYTES))
                if idx < 0: break
                if image_valid(data[at:idx+2]) == 'jpg':
                    end = idx+2; break
                probe = idx+2
        elif kind == 'png': end = _png_end(data, at)
        elif kind == 'webp': end = _webp_end(data, at)
        elif kind == 'bmp': end = _bmp_end(data, at)
        elif kind == 'gif':
            # GIF has no reliable fixed length; try candidate trailers bounded.
            probe = at+6
            while probe < min(len(data), at + MAX_MEDIA_BYTES):
                idx = data.find(b'\x3b', probe, min(len(data), at + MAX_MEDIA_BYTES))
                if idx < 0: break
                if image_valid(data[at:idx+1]) == 'gif':
                    end = idx+1; break
                probe = idx+1
        if end and image_valid(data[at:end]) == kind:
            covered_until = end
            emitted += 1
            yield data[at:end], at, 'whole_file_signature' if (at == 0 and end == len(data)) else 'embedded_image_carve'


def perceptual_signature(raw: bytes):
    """Return (difference-hash, coarse color, aspect) for a valid image."""
    try:
        from PIL import Image, ImageOps
        with Image.open(io.BytesIO(raw)) as im:
            if im.width <= 0 or im.height <= 0 or im.width * im.height > MAX_PIXELS:
                return None
            ratio = im.width / im.height
            mini = ImageOps.exif_transpose(im).convert('RGB').resize((9,8))
            pixels = list(mini.getdata())
        grays = [(r*299 + g*587 + b*114)//1000 for r,g,b in pixels]
        bitmask = 0
        for y in range(8):
            for x in range(8):
                bitmask = (bitmask << 1) | (grays[y*9+x] > grays[y*9+x+1])
        avg = tuple(sum(pixel[i] for pixel in pixels)//len(pixels) for i in range(3))
        return f'{bitmask:016x}', avg, round(ratio,3)
    except Exception:
        return None


def perceptual_hash(raw: bytes) -> str | None:
    signature = perceptual_signature(raw)
    return signature[0] if signature else None


def group_similar(records: list[dict], raw_lookup, *, threshold: int = 4) -> list[dict]:
    """Groups are *visual similarity hints*, never proof of identical files."""
    seeds = []
    members = {}
    for item in records:
        data = raw_lookup(item)
        signature = perceptual_signature(data) if data else None
        phash = signature[0] if signature else None
        item['perceptual_dhash64'] = phash
        assigned = None
        if signature:
            h, avg, aspect = signature
            for old_hash, old_color, old_aspect, group_id in seeds:
                if abs(aspect-old_aspect) > max(0.12, 0.12*old_aspect):
                    continue
                if sum((x-y)**2 for x,y in zip(avg,old_color)) > 40**2:
                    continue
                if (int(h,16)^int(old_hash,16)).bit_count() <= threshold:
                    assigned = group_id
                    break
        if assigned is None:
            assigned = f'visual-{len(members)+1:05d}'
            if signature:
                seeds.append((*signature, assigned))
        item['visual_group'] = assigned
        members.setdefault(assigned,[]).append(item['source_path'])
    return [{'id':gid,'items':paths} for gid,paths in members.items()]


def video_keyframe(video: Path, *, timeout: int = 40) -> bytes | None:
    """Extract first decodable frame locally with ffmpeg if installed.

    No network, video/audio transcription, metadata changes, or file writes
    except a bounded temporary frame. Not a recovery of deleted video blocks.
    """
    ffmpeg = shutil.which('ffmpeg')
    if not ffmpeg:
        return None
    with tempfile.TemporaryDirectory(prefix='aurix-video-frame-') as tmp:
        target = Path(tmp) / 'frame.jpg'
        try:
            proc = subprocess.run(
                [ffmpeg, '-nostdin', '-hide_banner', '-loglevel', 'error',
                 '-threads', '1', '-i', str(video), '-frames:v', '1',
                 '-vf', 'scale=1280:-2:force_original_aspect_ratio=decrease',
                 '-q:v', '4', '-y', str(target)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE, timeout=timeout, check=False)
            if proc.returncode or not target.is_file() or target.stat().st_size > MAX_MEDIA_BYTES:
                return None
            raw = target.read_bytes()
            return raw if image_valid(raw) == 'jpg' else None
        except (OSError, subprocess.TimeoutExpired, ValueError):
            return None


BMFF_TOP_LEVEL = {b'ftyp',b'moov',b'mdat',b'free',b'skip',b'wide',b'uuid',
                  b'moof',b'sidx',b'mfra',b'pdin',b'styp',b'prft'}
MAX_RAW_VIDEO = 256*1024*1024


def mp4_span(stream, start: int, total_size: int, *, max_bytes: int = MAX_RAW_VIDEO):
    """Return (start,length) for a contiguous BMFF candidate if complete.

    Checks top-level box sizes, requires ftyp+moov+mdat, and never claims
    fragmented/unrecoverable data was reconstructed. Optional ffmpeg validation
    happens after extraction. Called only on readable offline raw inputs.
    """
    cursor = start
    seen = set()
    for _ in range(150):
        if cursor + 8 > total_size or cursor - start > max_bytes:
            break
        stream.seek(cursor)
        header = stream.read(16)
        if len(header) < 8:
            break
        n = int.from_bytes(header[:4], 'big')
        kind = header[4:8]
        if kind not in BMFF_TOP_LEVEL or (_ == 0 and kind != b'ftyp'):
            break
        min_box = 8
        if n == 1:
            if len(header) < 16: break
            n = int.from_bytes(header[8:16],'big')
            min_box = 16
        elif n == 0:
            # Unbounded box: cannot reliably know where a carved file ends.
            break
        if n < min_box or n > max_bytes or cursor+n > total_size:
            break
        if kind == b'ftyp' and n > 4096:
            break
        seen.add(kind)
        cursor += n
        if b'ftyp' in seen and b'moov' in seen and b'mdat' in seen:
            return start, cursor-start
    return None
