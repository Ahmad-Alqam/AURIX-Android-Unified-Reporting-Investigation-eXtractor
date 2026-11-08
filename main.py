"""Interactive AURIX launcher.

Existing extractions always receive full ALEAPP analysis. Gemini is the
opt-in, free-tier-only default *image* stage from this launcher; its source
file reads are SHA-256-baseline checked and never mutate evidence.
"""
from datetime import datetime
from pathlib import Path
from acquisition import cli

ADB_PATH = Path(__file__).resolve().parent / "adb" / "ADBTOOL" / "adb.exe"


def main():
    print("AURIX Android acquisition and reporting")
    print("1. Collect from a connected Android phone")
    print("2. Analyze an existing Android extraction (FULL ALEAPP)")
    print("3. Rebuild normalization and timeline for an existing case")
    print("4. View / resume Gemini image analysis (NO ALEAPP rerun)")
    print("5. Exit")

    mode = input("Select an option [1]: ").strip() or "1"
    if mode == "5":
        print("Cancelled.")
        return
    if mode == "4":
        entered = input("Existing run-*/ directory path: ").strip().strip('"')
        if not entered:
            print("Cancelled; no run directory provided.")
            return
        run_dir = Path(entered).expanduser()
        if not run_dir.is_dir() or not (run_dir / "manifest.json").is_file():
            print("Select an existing run-*/ folder containing manifest.json.")
            return
        action = input("1. View saved gallery / 2. Resume image analysis [1]: ").strip() or "1"
        if action not in {"1", "2"}:
            print("Invalid option.")
            return
        manifest = __import__("json").loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
        arguments = ["resume-image", "--run-dir", str(run_dir)]
        if manifest.get("source_type") == "imported_directory":
            source = input("Original Android extraction directory path: ").strip().strip('"')
            if not source or not Path(source).expanduser().is_dir():
                print("Original Android extraction directory is required.")
                return
            arguments += ["--evidence-root", str(Path(source).expanduser())]
        if action == "1":
            arguments.append("--report-only")
        cli.main(arguments)
        return
    if mode == "3":
        entered = input("Existing run-*/ directory path: ").strip().strip('"')
        if not entered:
            print("Reprocessing cancelled; no run directory provided.")
            return
        run_dir = Path(entered).expanduser()
        if not run_dir.is_dir() or not (run_dir / "manifest.json").is_file():
            print("Reprocessing failed; select a run-*/ directory containing manifest.json.")
            return
        cli.main(["reprocess", "--run-dir", str(run_dir)])
        return

    if mode == "1":
        authorized = input("Confirm you are authorized to collect from this phone (yes/no): ").strip().lower()
        if authorized not in {"y", "yes"}:
            print("Collection cancelled; authorization was not confirmed.")
            return
        arguments = ["usb", "--adb-path", str(ADB_PATH), "--authorized"]
    elif mode == "2":
        source = input("Enter the existing extraction directory path: ").strip().strip('"')
        if not source:
            print("Import cancelled; no source directory provided.")
            return
        source_path = Path(source).expanduser()
        if not source_path.is_dir():
            print("Import failed; the source directory does not exist.")
            return
        arguments = ["import", "--source", str(source_path), "--aleapp-input-mode", "full"]
        print("FULL ALEAPP analysis selected automatically; no limited triage submenu.")
        is_data = input("Is the input root the extracted Android /data directory? (yes/no) [no]: ").strip().lower()
        if is_data in {"y", "yes"}:
            arguments.extend(["--scope", "android_data_directory"])
    else:
        print("Invalid selection; choose 1, 2, 3, 4, or 5.")
        return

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
