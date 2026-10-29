"""Command line: python -m parsers normalize --aleapp-output ... --manifest ... --output ..."""

import argparse
import json
import sys
from pathlib import Path

from .parser_manager import NormalizationError, normalize_aleapp
from .aleapp_tsv_reader import TsvInputError


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m parsers", description="Offline, read-only ALEAPP TSV normalization for AURIX")
    commands = parser.add_subparsers(dest="command", required=True)
    cmd = commands.add_parser("normalize", help="Normalize an existing completed ALEAPP report (without acquisition)")
    cmd.add_argument("--aleapp-output", type=Path, required=True, help="ALEAPP_Output_* directory or its _TSV Exports directory")
    cmd.add_argument("--manifest", type=Path, required=True, help="Corresponding AURIX run/manifest.json")
    cmd.add_argument("--output", type=Path, required=True, help="New, nonexistent destination directory outside ALEAPP source")
    cmd.add_argument("--jsonl-only", action="store_true", help="Skip the SQLite copy, useful for quick testing")
    cmd.add_argument("--max-field-mb", type=int, default=16, help="Maximum TSV field size accepted by Python CSV reader (default 16 MiB)")
    cmd.add_argument("--progress-every", type=int, default=25, help="Report progress every N exports (0 for no progress)")
    args = parser.parse_args(argv)
    try:
        summary = normalize_aleapp(
            aleapp_output=args.aleapp_output,
            manifest_path=args.manifest,
            output=args.output,
            write_sqlite=not args.jsonl_only,
            max_field_mb=args.max_field_mb,
            progress_every=args.progress_every,
        )
    except (NormalizationError, TsvInputError, FileNotFoundError, PermissionError, OSError, ValueError) as exc:
        print(f"Normalization failed: {exc}", file=sys.stderr)
        return 1
    print("Normalization completed successfully.")
    print(f"Exports: {summary['exports_processed']}/{summary['total_exports']}")
    print(f"Rows seen: {summary['rows_seen']:,}; normalized: {summary['records_normalized']:,}; rejected: {summary['rows_rejected']:,}")
    print("Timestamp statuses: " + json.dumps(summary["by_timestamp_status"], sort_keys=True))
    print("Category counts: " + json.dumps(summary["by_category"], sort_keys=True))
    print(f"Outputs: {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
