
"""Read-only, chunked SHA-256 hashing of regular local files."""

import hashlib
import os
import stat
from pathlib import Path


class IntegrityError(Exception):
    """A source file could not be safely hashed."""


def _regular_file(info: os.stat_result) -> bool:
    # On Windows, reparse points include symbolic links and junctions.
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    attributes = getattr(info, "st_file_attributes", 0)

    return (
        stat.S_ISREG(info.st_mode)
        and not (attributes & reparse)
    )


def sha256_file(path: Path, max_bytes: int) -> tuple[str, int]:
    """
    Calculate SHA-256 without changing the file.

    Security:
    - Reject symbolic links and special files.
    - Reject files exceeding the configured limit.
    - Detect common concurrent file changes.
    - Read one megabyte at a time.

    Returns:
        (SHA-256 digest, number of bytes read)
    """

    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")

    path = Path(path)

    # lstat checks the path without following a final symbolic link.
    before = path.lstat()

    if not _regular_file(before) or path.is_symlink():
        raise IntegrityError("Not a regular file")

    if before.st_size > max_bytes:
        raise IntegrityError("File exceeds size limit")

    flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )

    fd = os.open(path, flags)

    try:
        opened = os.fstat(fd)

        # Confirm the opened file matches the one we inspected.
        if (
            not _regular_file(opened)
            or (opened.st_dev, opened.st_ino)
            != (before.st_dev, before.st_ino)
        ):
            raise IntegrityError("Source changed while opening")

        digest = hashlib.sha256()
        size = 0

        # Hash incrementally rather than loading the whole file.
        with os.fdopen(fd, "rb", closefd=False) as stream:
            while chunk := stream.read(1024 * 1024):

                size += len(chunk)

                if size > max_bytes:
                    raise IntegrityError("File grew past size limit")

                digest.update(chunk)

        # Recheck size and modification time after hashing.
        after = os.fstat(fd)

        if (
            (before.st_size, before.st_mtime_ns)
            != (after.st_size, after.st_mtime_ns)
            or size != after.st_size
        ):
            raise IntegrityError("Source changed during hashing")

        return digest.hexdigest(), size

    finally:
        os.close(fd)
