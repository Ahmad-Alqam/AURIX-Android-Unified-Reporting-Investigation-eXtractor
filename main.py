"""AURIX launcher: new acquisition, existing extraction, or saved case.

Reports are generated automatically after a successful investigation index build,
including completed image-analysis resume and manual index refreshes. No new
menu action or cloud request is introduced by this reporting integration.
"""
from __future__ import annotations

from datetime import datetime
import json
from pathlib import Path

from acquisition import cli


ADB_PATH = Path(__file__).resolve().parent / "adb" / "ADBTOOL" / "adb.exe"


def _generate_reports_after_index(run: Path | None) -> None:
    """Export both reports only from an indexed, source-verified case.

    Reporting is a non-destructive final stage. A missing browser, unmet
    dependency, or report-rendering error must never invalidate the completed
    acquisition or investigation index.
    """
    if run is None:
        return
    try:
        run = Path(run)
    except (TypeError, ValueError):
        print("Reporting skipped: investigation did not return a valid case path.")
        return
    output = run / "reporting"
    print("\nREPORTING PHASE: generating technical and non-technical forensic reports...")
    try:
        from reporting import generate_reports

        result = generate_reports(run, output, fmt="both")
    except Exception as exc:
        # Keep a failed PDF renderer or absent optional reporting dependency
        # separate from the forensic processing status. No evidence is touched.
        print(f"Reporting phase could not complete: {exc}")
        print("Investigation outputs are preserved. Retry reporting separately after fixing the error.")
        return
    print("Forensic reports generated:", result["output_directory"])
    for name in result.get("generated_files", []):
        if name.endswith(".pdf"):
            print("  ", name)


def _select_case() -> tuple[Path, dict] | None:
    entered = input("Existing AURIX run-*/ directory path: ").strip().strip('"')
    if not entered:
        print("No case selected.")
        return None
    run = Path(entered).expanduser()
    if run.is_symlink() or not run.is_dir() or not run.name.startswith("run-"):
        print("Select an existing run-*/ directory (not a symbolic link).")
        return None
    manifest_file = run / "manifest.json"
    if manifest_file.is_symlink() or not manifest_file.is_file():
        print("Select a run-*/ directory containing a regular manifest.json.")
        return None
    try:
        manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        print(f"Cannot read the case manifest: {exc}")
        return None
    if not isinstance(manifest, dict):
        print("Invalid case manifest: expected a JSON object.")
        return None
    if manifest.get("run_id") and manifest["run_id"] != run.name:
        print("Invalid case manifest: run identifier does not match the folder.")
        return None
    return run.resolve(), manifest


def _image_action(run: Path, manifest: dict, *, resume: bool) -> None:
    arguments = ["resume-image", "--run-dir", str(run)]
    if manifest.get("source_type") == "imported_directory":
        # Gemini's gallery renderer also resolves the original import's media
        # inventory, even when report-only is selected. No upload occurs.
        entered = input("Original Android extraction directory path: ").strip().strip('"')
        if not entered or not Path(entered).expanduser().is_dir():
            print("Image action cancelled: the original extraction directory is required.")
            return
        arguments.extend(["--evidence-root", str(Path(entered).expanduser())])
    if not resume:
        arguments.append("--report-only")
    cli.main(arguments)
    if resume and (run / "normalized" / "forensic_records.jsonl").is_file():
        # New Gemini records can invalidate hashes in the derived index.
        from investigation.launcher import build_verified_index
        try:
            build_verified_index(run)
        except Exception as exc:
            print(f"Image stage completed, but investigation indexing failed: {exc}")
            print("Original image findings are preserved. Retry from Advanced Case Maintenance.")
        else:
            _generate_reports_after_index(run)


def _case_maintenance(run: Path) -> None:
    """Explicit advanced operations; no automatic evidence rewriting."""
    while True:
        print("\nADVANCED CASE MAINTENANCE")
        print("1. Rebuild / verify investigation index (offline)")
        print("2. Reprocess normalization and timeline (refresh derived outputs)")
        print("0. Back to case workspace")
        action = input("Maintenance option [0]: ").strip() or "0"
        if action == "0":
            return
        if action == "1":
            from investigation.launcher import build_verified_index
            try:
                build_verified_index(run)
            except Exception as exc:
                print(f"Investigation index rebuild failed: {exc}")
            else:
                _generate_reports_after_index(run)
        elif action == "2":
            print("Reprocessing refreshes the canonical normalized/ and timeline/ outputs after successful validation.")
            print("The source evidence and acquisition manifest remain unchanged. Rebuild the investigation index afterward if required.")
            if input("Type REPROCESS to continue: ").strip() != "REPROCESS":
                print("Reprocessing cancelled.")
                continue
            cli.main(["reprocess", "--run-dir", str(run)])
        else:
            print("Invalid maintenance option.")


def open_case_workspace() -> None:
    selected = _select_case()
    if selected is None:
        return
    run, manifest = selected
    print("\nOpened case:", run)
    while True:
        print("\nAURIX CASE WORKSPACE")
        print("1. Investigate evidence (overview, timeline, search, correlations, AI)")
        print("2. View saved Gemini image gallery (offline)")
        print("3. Resume Gemini image analysis")
        print("4. Advanced case maintenance")
        print("0. Close case")
        action = input("Case option [1]: ").strip() or "1"
        if action == "0":
            return
        if action == "1":
            from investigation.launcher import open_investigation
            from investigation.evidence_index import InvestigationError
            import sqlite3
            try:
                open_investigation(run)
            except (InvestigationError, sqlite3.DatabaseError, OSError, ValueError) as exc:
                print(f"Cannot open investigation: {exc}")
        elif action == "2":
            _image_action(run, manifest, resume=False)
        elif action == "3":
            _image_action(run, manifest, resume=True)
        elif action == "4":
            _case_maintenance(run)
        else:
            print("Invalid case option.")


def main() -> None:
    print("AURIX — Android Forensic Investigation")
    print("1. Acquire from Android Device")
    print("2. Analyze Existing Extraction")
    print("3. Open / Resume Existing Case")
    print("4. Exit")

    mode = input("Select an option [1]: ").strip() or "1"
    if mode == "4":
        print("Exited.")
        return
    if mode == "3":
        open_case_workspace()
        return
    if mode == "1":
        authorized = input("Confirm you are authorized to collect from this phone (yes/no): ").strip().lower()
        if authorized not in {"y", "yes"}:
            print("Collection cancelled; authorization was not confirmed.")
            return
        arguments = ["usb", "--adb-path", str(ADB_PATH), "--authorized"]
    elif mode == "2":
        entered = input("Enter the existing extraction directory path: ").strip().strip('"')
        if not entered:
            print("Import cancelled; no source directory provided.")
            return
        source = Path(entered).expanduser()
        if not source.is_dir():
            print("Import failed; the source directory does not exist.")
            return
        arguments = ["import", "--source", str(source), "--aleapp-input-mode", "full"]
        print("FULL ALEAPP analysis selected automatically.")
        is_data = input("Is the input root the extracted Android /data directory? (yes/no) [no]: ").strip().lower()
        if is_data in {"y", "yes"}:
            arguments.extend(["--scope", "android_data_directory"])
    else:
        print("Invalid selection; choose 1, 2, 3, or 4.")
        return

    entered = input(r"Enter case output directory (e.g. D:\Desktop\AURIX_Workspace): ").strip().strip('"')
    if not entered:
        print("Cancelled; a case output directory is required.")
        return
    workspace = Path(entered).expanduser()
    if workspace.exists() and not workspace.is_dir():
        print("Invalid output directory: the selected path is a file.")
        return
    arguments.extend(["--workspace", str(workspace)])
    case_id = datetime.now().strftime("AURIX-%Y%m%d-%H%M%S")
    arguments.extend(["--case-id", case_id, "--with-aleapp"])
    case_dir = workspace / case_id
    before = {p.name for p in case_dir.glob("run-*")} if case_dir.is_dir() else set()
    print("Starting case:", case_id)
    cli.main(arguments)
    # Build the offline index only if a unique successfully processed run exists.
    from investigation.launcher import auto_build_new_case
    indexed_run = auto_build_new_case(workspace, case_id, before)
    _generate_reports_after_index(indexed_run)


if __name__ == "__main__":
    main()
