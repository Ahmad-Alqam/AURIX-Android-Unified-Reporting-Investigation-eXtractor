"""Opt-in offline carving of contiguous images from *readable, decrypted* raw data.

NOT a filesystem parser. Does not access raw phone block devices, defeat FBE,
rebuild fragmented images, or claim that every carved image was deleted.
Results are SHA-256-linked derived evidence and can be analyzed by Gemini.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import shutil
import tempfile

from .deep_media import (_derive, _atomic_json, OUTPUT, MAX_RECORDS, DeepMediaError)
from .media_carving import (carve_images, MAX_MEDIA_BYTES, mp4_span,
                            video_keyframe, MAX_RAW_VIDEO)
from .source import load_manifest, locate_run, HEX64, sha256_bounded, SourceError

RAW_DIR = 'raw-image-recovery'
MAX_RAW_BYTES = 16 * 1024**3
MAX_RAW_IMAGES = 5000
WINDOW_BYTES = 24 * 1024 * 1024
ADVANCE_BYTES = 4 * 1024 * 1024  # overlapping windows capture images <=20 MiB


def _safe_raw(path: Path) -> Path:
    path = Path(path).expanduser()
    if path.is_symlink():
        raise DeepMediaError('Raw input must not be a symlink')
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise DeepMediaError('Raw input does not exist') from exc
    if not stat.S_ISREG(metadata.st_mode):
        raise DeepMediaError('Raw input must be an ordinary regular file')
    return path.resolve(strict=True)


def _stream_hash(path: Path, max_bytes: int):
    sha = hashlib.sha256(); length = 0
    with path.open('rb') as fh:
        while chunk := fh.read(2*1024*1024):
            length += len(chunk)
            if length > max_bytes:
                raise DeepMediaError('Raw source exceeds configured size limit')
            sha.update(chunk)
    return sha.hexdigest(), length


def carve_raw_image(*, run_dir: Path, raw_image: Path, max_scan_bytes: int = 2 * 1024**3,
                    max_images: int = 500) -> dict:
    """Carve intact JPEG/PNG/WebP/GIF/BMP image streams into derived evidence."""
    if not 0 < max_images <= MAX_RAW_IMAGES or not 0 < max_scan_bytes <= MAX_RAW_BYTES:
        raise DeepMediaError('Invalid raw carving bounds')
    run = locate_run(Path(run_dir))
    raw = _safe_raw(raw_image)
    if raw.is_relative_to(run):
        raise DeepMediaError('Raw image must be outside the output run directory')
    if raw.stat().st_size > max_scan_bytes:
        raise DeepMediaError('Source exceeds max_scan_bytes; supply a larger approved bound')
    digest, size = _stream_hash(raw, max_scan_bytes)
    media_out = run / OUTPUT
    if media_out.is_symlink(): raise DeepMediaError('Unsafe image output directory')
    media_out.mkdir(exist_ok=True)
    images = media_out / 'images'
    if images.is_symlink(): raise DeepMediaError('Unsafe image folder')
    images.mkdir(exist_ok=True)
    items = []; keys=set(); seen_offsets=set()
    with raw.open('rb') as fh:
        for window_start in range(0,size,ADVANCE_BYTES):
            if len(items) >= max_images: break
            fh.seek(window_start)
            window = fh.read(WINDOW_BYTES)
            if not window: break
            for content, offset, method in carve_images(window,
                       max_hits=min(32,max_images-len(items))):
                absolute = window_start+offset
                if absolute in seen_offsets: continue
                seen_offsets.add(absolute)
                item = _derive(media_out,content,parent=f'raw:{raw.name}',
                               parent_sha=digest,kind='raw_contiguous_image_carve',
                               offset=absolute)
                if item is None: continue
                item['provenance'].update({'raw_source':str(raw),
                                           'recovery_interpretation':'intact media stream in raw bytes; deletion status unknown',
                                           'raw_file_sha256':digest,'raw_size_bytes':size})
                if item['sha256'] not in keys:
                    items.append(item);keys.add(item['sha256'])
                else:
                    next(r for r in items if r['sha256']==item['sha256']).setdefault('alternate_sources',[]).append(item['provenance'])
    # Independently scan ISO-BMFF box headers for intact MP4/MOV/3GP files.
    # This does not reconstruct fragmented files or decrypt raw userdata.
    raw_video_items = []
    if size >= 32:
        raw_output = run / RAW_DIR
        if raw_output.is_symlink() or (raw_output.exists() and not raw_output.is_dir()):
            raise DeepMediaError('Unsafe raw recovery output directory')
        raw_output.mkdir(exist_ok=True)
        video_dir = raw_output / 'videos'
        if video_dir.is_symlink():
            raise DeepMediaError('Unsafe raw video output folder')
        video_dir.mkdir(parents=True,exist_ok=True)
        with raw.open('rb') as stream:
            pos=0; checked=set()
            while pos < size and len(raw_video_items) < min(100,max_images):
                stream.seek(pos)
                block=stream.read(4*1024*1024+16)
                if not block: break
                cursor=0
                while len(raw_video_items) < min(100,max_images):
                    at=block.find(b'ftyp',cursor)
                    if at < 0: break
                    cursor=at+4
                    absolute=pos+at-4
                    if absolute < 0 or absolute in checked: continue
                    checked.add(absolute)
                    span=mp4_span(stream,absolute,size)
                    if not span:continue
                    offset,length=span
                    if length > MAX_RAW_VIDEO:continue
                    stream.seek(offset)
                    contents=stream.read(length)
                    if len(contents) != length:continue
                    mp4_hash=hashlib.sha256(contents).hexdigest()
                    target=video_dir/(mp4_hash+'.mp4')
                    if target.is_symlink():raise DeepMediaError('Unsafe recovered video path')
                    if target.exists():
                        if sha256_bounded(target,MAX_RAW_VIDEO) != (mp4_hash,length):
                            raise DeepMediaError('Recovered video changed')
                    else:
                        # Random-named temp avoids following an untrusted
                        # preexisting file under the analysis output tree.
                        with tempfile.NamedTemporaryFile('wb',dir=video_dir,
                              prefix='.aurix-raw-video-',delete=False) as out:
                            tmp=Path(out.name)
                            try:
                                out.write(contents)
                                out.flush();os.fsync(out.fileno())
                            finally:
                                pass
                        try:os.replace(tmp,target)
                        finally:tmp.unlink(missing_ok=True)
                    item={'source_path':f'{RAW_DIR}/videos/{mp4_hash}.mp4',
                          'sha256':mp4_hash,'size_bytes':length,
                          'source_raw_sha256':digest,'byte_offset':offset,
                          'verification':'contiguous_iso_bmff_boxes_only'}
                    frame=video_keyframe(target)
                    if frame:
                        derived=_derive(media_out,frame,parent=f'raw:{raw.name}',
                              parent_sha=digest,kind='raw_contiguous_video_keyframe',
                              offset=offset)
                        if derived:
                            derived['provenance'].update({'raw_source':str(raw),
                                'recovery_interpretation':'intact contiguous video stream; deletion status unknown',
                                'raw_file_sha256':digest,'raw_size_bytes':size,
                                'recovered_video':item['source_path']})
                            if derived['sha256'] not in keys:
                                items.append(derived);keys.add(derived['sha256'])
                            item['verification']='ffmpeg_frame_decoded'
                    raw_video_items.append(item)
                pos += 4*1024*1024
    # Recheck source; a changing dump is not acceptable forensic input.
    if _stream_hash(raw,max_scan_bytes) != (digest,size):
        raise DeepMediaError('Raw source changed during recovery')
    out = run / RAW_DIR
    if out.is_symlink(): raise DeepMediaError('Unsafe raw-recovery output directory')
    out.mkdir(exist_ok=True)
    index = {'schema':1,'manifest_sha256':hashlib.sha256((run/'manifest.json').read_bytes()).hexdigest(),
             'raw_source':str(raw), 'raw_sha256':digest, 'raw_size_bytes':size,
             'results':items,'recovered_video_candidates':raw_video_items,'status':'completed',
             'limitations':['Only intact contiguous visible images are carved',
                            'Cannot decrypt Android FBE, overcome TRIM, or recover fragmented files',
                            'Carving alone does not establish deletion status']}
    _atomic_json(out/'index.json',index)
    return index


def load_raw_recovery(run: Path):
    location = run / RAW_DIR / 'index.json'
    if not location.is_file() or location.is_symlink():return []
    data=json.loads(location.read_text('utf-8'))
    if data.get('schema') != 1 or data.get('status') != 'completed':
        raise DeepMediaError('Incomplete raw recovery index')
    if data.get('manifest_sha256') != hashlib.sha256((run/'manifest.json').read_bytes()).hexdigest():
        raise DeepMediaError('Raw recovery belongs to a different acquisition manifest')
    raw=_safe_raw(Path(data['raw_source']))
    if (digest:=data.get('raw_sha256')) is None or not HEX64.fullmatch(digest):
        raise DeepMediaError('Invalid raw-source digest')
    if _stream_hash(raw,MAX_RAW_BYTES) != (digest,data.get('raw_size_bytes')):
        raise DeepMediaError('Raw source hash differs from carving baseline')
    rows=data.get('results')
    if not isinstance(rows,list): raise DeepMediaError('Invalid raw recovery records')
    return rows


def main(argv=None):
    p=argparse.ArgumentParser(description='Offline media carving of a readable, decrypted raw export')
    p.add_argument('--run-dir',type=Path,required=True)
    p.add_argument('--raw-image',type=Path,required=True)
    p.add_argument('--max-scan-gb',type=int,default=2,help='Maximum approved scan size in GiB')
    p.add_argument('--max-images',type=int,default=500)
    a=p.parse_args(argv)
    result=carve_raw_image(run_dir=a.run_dir,raw_image=a.raw_image,
                          max_scan_bytes=a.max_scan_gb*1024**3,max_images=a.max_images)
    print(f"Raw image carving: {len(result['results'])} intact image(s); "
          f"source SHA-256 {result['raw_sha256']}")
    print(locate_run(a.run_dir)/RAW_DIR/'index.json')

if __name__=='__main__':main()
