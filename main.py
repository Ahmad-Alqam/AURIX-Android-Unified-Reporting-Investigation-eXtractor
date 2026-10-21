"""Interactive one-command launcher for AURIX."""

from datetime import datetime
from pathlib import Path

from acquisition import cli


ADB_PATH = (
    Path(__file__).resolve().parent
    / "adb"
    / "ADBTOOL"
    / "adb.exe"
)


def main():
    print("AURIX Android acquisition and reporting")
    print("1. Collect from a connected Android phone")
    print("2. Analyze an existing Android extraction")
    print("3. Exit")

    mode = input("Select an option [1]: ").strip() or "1"

    if mode == "3":
        print("Cancelled.")
        return

    if mode == "1":
        authorized = input(
            "Confirm you are authorized to collect from this phone (yes/no): "
        ).strip().lower()
        if authorized not in {"y", "yes"}:
            print("Collection cancelled; authorization was not confirmed.")
            return

        arguments = [
            "usb",
            "--adb-path",
            str(ADB_PATH),
            "--authorized",
        ]
    elif mode == "2":
        source = input(
            "Enter the existing extraction directory path: "
        ).strip().strip('"')
        if not source:
            print("Import cancelled; no source directory was provided.")
            return
        if not Path(source).expanduser().is_dir():
            print("Import failed; the source directory does not exist.")
            return

        arguments = ["import", "--source", str(Path(source).expanduser())]
    else:
        print("Invalid selection; choose 1, 2, or 3.")
        return

    case_id = datetime.now().strftime("AURIX-%Y%m%d-%H%M%S")
    arguments.extend(["--case-id", case_id, "--with-aleapp"])

    print("Starting case:", case_id)
    cli.main(arguments)


if __name__ == "__main__":
    main()
