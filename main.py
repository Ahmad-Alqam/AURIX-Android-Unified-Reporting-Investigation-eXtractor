"""Interactive launcher for AURIX acquisition and ALEAPP forensic analysis.

Imported extractions default to full ALEAPP filesystem analysis without an
output-size or runtime cap. A limited triage alternative remains available.
Original source evidence is never modified by the analysis runner.
"""

from datetime import datetime
from pathlib import Path

from acquisition import cli


ADB_PATH = Path(__file__).resolve().parent / "adb" / "ADBTOOL" / "adb.exe"
TRIAGE_CATEGORIES = (
    "device_info,call_history,sms,app_usage,installed_apps,chromium,firefox,wifi"
)


def main():
    print("AURIX Android acquisition and reporting")
    print("1. Collect from a connected Android phone")
    print("2. Analyze an existing Android extraction")
    print("3. Reprocess an existing AURIX case (no ALEAPP rerun)")
    print("4. Exit")

    mode = input("Select an option [1]: ").strip() or "1"
    if mode == "4":
        print("Cancelled.")
        return
    if mode == "3":
        entered = input("Existing run-*/ directory path: ").strip().strip('"')
        if not entered:
            print("Reprocessing cancelled; no run directory was provided.")
            return
        run_dir = Path(entered).expanduser()
        if not run_dir.is_dir() or not (run_dir / "manifest.json").is_file():
            print("Reprocessing failed; select a run-*/ directory containing manifest.json.")
            return
        cli.main(["reprocess", "--run-dir", str(run_dir)])
        return

    if mode == "1":
        authorized = input(
            "Confirm you are authorized to collect from this phone (yes/no): "
        ).strip().lower()
        if authorized not in {"y", "yes"}:
            print("Collection cancelled; authorization was not confirmed.")
            return
        arguments = ["usb", "--adb-path", str(ADB_PATH), "--authorized"]

    elif mode == "2":
        source = input("Enter the existing extraction directory path: ").strip().strip('"')
        if not source:
            print("Import cancelled; no source directory was provided.")
            return
        source_path = Path(source).expanduser()
        if not source_path.is_dir():
            print("Import failed; the source directory does not exist.")
            return
        arguments = ["import", "--source", str(source_path)]
        print("\nALEAPP analysis scope:")
        print("1. FULL INPUT — ALEAPP scans the entire supplied extraction (default)")
        print("   No output-size or time cap; free-disk-space protection remains on.")
        print("2. LIMITED TRIAGE — 8 categories; NOT a complete examination")
        selection = input("Choose analysis scope [1]: ").strip() or "1"
        if selection == "1":
            arguments.extend(["--aleapp-input-mode", "full"])
            print("Full ALEAPP filesystem analysis selected. It can create many GB of output.")
        elif selection == "2":
            arguments.extend([
                "--aleapp-input-mode", "candidate-view",
                "--aleapp-categories", TRIAGE_CATEGORIES,
                "--aleapp-input-max-mb", "512",
            ])
            print("Limited triage selected. Missing results do NOT prove missing evidence.")
        else:
            print("Invalid analysis scope; cancelled.")
            return
        is_data = input(
            "Is the input root the extracted Android /data directory? (yes/no) [no]: "
        ).strip().lower()
        if is_data in {"y", "yes"}:
            arguments.extend(["--scope", "android_data_directory"])

    else:
        print("Invalid selection; choose 1, 2, 3, or 4.")
        return

    # Ask for the destination in BOTH USB collection and imported-extraction modes.
    # The acquisition CLI will create this directory if it does not already exist.
    workspace_input = input(
        r"Enter case output directory (e.g. D:\Desktop\AURIX_Workspace): "
    ).strip().strip('"')
    if not workspace_input:
        print("Cancelled; a case output directory is required.")
        return
    workspace_path = Path(workspace_input).expanduser()
    if workspace_path.exists() and not workspace_path.is_dir():
        print("Invalid output directory: the selected path is a file.")
        return
    arguments.extend(["--workspace", str(workspace_path)])

    case_id = datetime.now().strftime("AURIX-%Y%m%d-%H%M%S")
    arguments.extend(["--case-id", case_id, "--with-aleapp"])
    print("Starting case:", case_id)
    cli.main(arguments)


if __name__ == "__main__":
    main()
