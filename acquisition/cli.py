
"""AURIX Android acquisition and reporting command line."""

import argparse
import json

from pathlib import Path

from .aleapp_runner import (
    AleappError,
    AleappRunner,
    attach_analysis_result
)
from .aleapp_installer import (
    ALEAPP_VERSION,
    AleappInstallError,
    AleappInstaller
)
from .dataset_importer import import_dataset
from .phone_collector import PhoneCollector, PhoneError
from integrity.integrity_verification import IntegrityError


DEFAULT_WORKSPACE = Path("C:/AURIX-Cases")


def main(argv=None):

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
            type=Path,
            default=DEFAULT_WORKSPACE,
            help=(
                "Case output root (default: "
                + str(DEFAULT_WORKSPACE)
                + ")"
            )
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

        aleapp_options = command.add_mutually_exclusive_group()
        aleapp_options.add_argument(
            "--with-aleapp",
            action="store_true",
            help=(
                "Download and run the pinned official ALEAPP "
                "release (first run requires internet)"
            )
        )
        aleapp_options.add_argument(
            "--aleapp-path",
            type=Path,
            help=(
                "Use an already installed ALEAPP executable or "
                "aleapp.py instead of the managed release"
            )
        )

    args = parser.parse_args(argv)

    # Check resource limits before processing.
    if args.max_file_mb <= 0 or args.max_total_mb <= 0:
        parser.error("Size limits must be positive")

    # Require explicit authorization for USB collection.
    if args.mode == "usb" and not args.authorized:
        parser.error(
            "USB collection requires --authorized"
        )

    try:
        args.workspace.mkdir(parents=True, exist_ok=True)
        print("Case output root:", args.workspace.resolve())

        aleapp = None

        if args.with_aleapp:
            print(
                "Preparing managed ALEAPP v"
                + ALEAPP_VERSION
                + " (first use downloads about 55 MB)...",
                flush=True
            )
            installer = AleappInstaller()
            executable = installer.install()
            aleapp = AleappRunner(
                executable,
                tool_version="v" + ALEAPP_VERSION,
                distribution_sha256=installer.distribution_sha256
            )

        elif args.aleapp_path is not None:
            aleapp = AleappRunner(args.aleapp_path)

        if args.mode == "import":

            manifest = import_dataset(
                args.source,
                args.workspace,
                args.case_id,
                args.max_file_mb,
                args.max_total_mb,
                acquisition_scope=args.scope,
                run_inventory=aleapp is None
            )

        else:

            collector = PhoneCollector(args.adb_path)

            manifest = collector.collect(
                args.workspace,
                args.case_id,
                args.max_file_mb,
                args.max_total_mb
            )

        if aleapp is not None:
            run_directory = manifest.parent
            source_directory = (
                args.source
                if args.mode == "import"
                else run_directory / "collected"
            )
            result = aleapp.run(
                source_directory,
                run_directory / "aleapp-report"
            )
            attach_analysis_result(manifest, result)
            print("ALEAPP status:", result.status)
            print(
                "ALEAPP report:",
                run_directory / "aleapp-report"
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

        if data["scan_status"] == "not_performed":
            print("AURIX artifact inventory: not performed (ALEAPP mode)")
        else:
            print("Selected files:", len(data["records"]))
            print("Statuses:", statuses)

        print("Warnings:", len(data["warnings"]))

        print(
            "Review manifest warnings before interpreting results."
        )

        if aleapp is not None and result.status != "completed":
            parser.exit(
                1,
                "ALEAPP analysis did not complete; see "
                + str(run_directory / "aleapp-report" / "aleapp.log")
                + "\n"
            )

    except (
        OSError,
        AleappError,
        AleappInstallError,
        IntegrityError,
        PhoneError,
        ValueError
    ) as error:

        parser.exit(
            1,
            "AURIX processing failed ("
            + type(error).__name__
            + "): "
            + str(error)
            + "\n"
        )


if __name__ == "__main__":
    main()
