"""Strict streaming TSV input reader for completed ALEAPP exports."""

import csv
import hashlib
from pathlib import Path
from typing import Dict, Iterator, Optional, Tuple


class TsvInputError(ValueError):
    """Invalid or inconsistent ALEAPP TSV input."""


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def locate_exports(aleapp_output: Path) -> Path:
    root = aleapp_output.expanduser().resolve(strict=True)
    directory = root if root.name.casefold() == "_tsv exports" else root / "_TSV Exports"
    if not directory.is_dir():
        raise TsvInputError(f"Missing ALEAPP _TSV Exports directory under: {root}")
    return directory


def export_files(export_directory: Path) -> Iterator[Path]:
    files = sorted(export_directory.glob("*.tsv"), key=lambda p: (p.name.casefold(), p.name))
    if not files:
        raise TsvInputError(f"No TSV exports found in {export_directory}")
    for file in files:
        # Do not follow an unexpected symlink out of the evidence export tree.
        if file.is_symlink() or not file.is_file() or file.resolve().parent != export_directory.resolve():
            raise TsvInputError(f"Unsafe or nonregular export: {file.name}")
        yield file


def iter_tsv_rows(path: Path, max_field_mb: int = 16) -> Iterator[Tuple[int, Dict[str, str], Optional[str]]]:
    """Yield 1-based *data-record* index, original columns and validation error.

    Dict keys are original ALEAPP headers, untouched; malformed-width rows are
    reported without silently losing cells or shifting columns.
    """
    if max_field_mb < 1:
        raise ValueError("max_field_mb must be at least 1")
    csv.field_size_limit(max_field_mb * 1024 * 1024)
    with path.open("r", encoding="utf-8-sig", errors="strict", newline="") as stream:
        reader = csv.reader(stream, delimiter="\t", quoting=csv.QUOTE_MINIMAL, strict=True)
        try:
            header = next(reader)
        except StopIteration:
            raise TsvInputError("Empty TSV with no header")
        if not header or any(not col.strip() for col in header):
            raise TsvInputError("TSV header contains empty field names")
        if len(set(header)) != len(header):
            raise TsvInputError("TSV header contains duplicate field names")
        if "\x00" in "".join(header):
            raise TsvInputError("TSV header contains NUL byte")
        for row_index, cells in enumerate(reader, start=1):
            if len(cells) != len(header):
                # Preserve the row number; avoid logging evidence values.
                yield row_index, {}, f"column_count_mismatch: expected={len(header)}, actual={len(cells)}"
                continue
            yield row_index, dict(zip(header, cells)), None
