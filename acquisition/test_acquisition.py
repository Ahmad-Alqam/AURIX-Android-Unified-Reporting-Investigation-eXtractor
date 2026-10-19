
"""AURIX Stage 2 command-line acquisition test."""

import argparse
import json

from pathlib import Path

from .dataset_importer import import_dataset
from .phone_collector import PhoneCollector, PhoneError
from integrity.integrity_verification import IntegrityError


def main():

    parser = argparse.ArgumentParser(
        description="AURIX selective forensic acquisition"
    )

    # The application supports two evidence source types.
    sub = parser.add_subparsers(
        dest="mode",
        required=True
    )

    # Option 1: Existing forensic dataset.
    imported = sub.add_parser(
        "import",
        help="Inventory an existing extracted dataset directory"
    )

    imported.add_argument(
        "--source",
        required=True,
        type=Path
    )

    # Explicitly describe the type of imported extraction.
    # Never infer the Android version or partition from the folder name.
    imported.add_argument(
        "--scope",
        choices=[
            "unknown_directory",
            "android_data_directory",
            "other_extracted_directory"
        ],
        default="unknown_directory"
    )

    # Option 2: Rooted USB-connected Android phone.
    usb = sub.add_parser(
        "usb",
        help="Collect selected files from a rooted USB test phone"
    )

    usb.add_argument(
        "--adb-path",
        required=True,
        help="Explicit path to trusted adb.exe"
    )

    usb.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm authority to collect data from this device"
    )

    # Shared configuration for both source types.
    for command in (imported, usb):

        command.add_argument(
            "--workspace",
            required=True,
            type=Path
        )

        command.add_argument(
            "--case-id",
            required=True
        )

        command.add_argument(
            "--max-file-mb",
            type=int,
            default=256
        )

        command.add_argument(
            "--max-total-mb",
            type=int,
            default=2048
        )

    args = parser.parse_args()

    # Check resource limits before processing.
    if args.max_file_mb <= 0 or args.max_total_mb <= 0:
        parser.error("Size limits must be positive")

    # Require explicit authorization for USB collection.
    if args.mode == "usb" and not args.authorized:
        parser.error(
            "USB collection requires --authorized"
        )

    try:
        if args.mode == "import":

            manifest = import_dataset(
                args.source,
                args.workspace,
                args.case_id,
                args.max_file_mb,
                args.max_total_mb,
                acquisition_scope=args.scope
            )

        else:

            collector = PhoneCollector(args.adb_path)

            manifest = collector.collect(
                args.workspace,
                args.case_id,
                args.max_file_mb,
                args.max_total_mb
            )

        # Read the generated manifest and display a short summary.
        data = json.loads(
            manifest.read_text(encoding="utf-8")
        )

        statuses = {}

        for record in data["records"]:
            status = record["status"]
            statuses[status] = statuses.get(status, 0) + 1

        print("Manifest:", manifest)
        print("Selected files:", len(data["records"]))
        print("Statuses:", statuses)
        print("Warnings:", len(data["warnings"]))

        print(
            "Review manifest warnings before interpreting results."
        )

    except (
        OSError,
        IntegrityError,
        PhoneError,
        ValueError
    ) as error:

        parser.exit(
            1,
            "Acquisition failed: "
            + type(error).__name__
            + "\n"
        )


if __name__ == "__main__":
    main()
