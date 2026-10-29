
"""AURIX Android acquisition and reporting command line."""

import argparse
import json
import uuid

from pathlib import Path

from .aleapp_runner import (
    AleappError,
    AleappRunner,
    attach_analysis_result,
    attach_analysis_state
)
from .aleapp_installer import (
    ALEAPP_VERSION,
    AleappInstallError,
    AleappInstaller
)
from .dataset_importer import import_dataset
from .artifact_discovery import CATEGORIES
from .candidate_view import CandidateViewError, build_candidate_view
from .report_dedup import deduplicate_report
from .source_consistency import verify_candidate_baselines
from .phone_collector import PhoneCollector, PhoneError
from integrity.integrity_verification import IntegrityError
from parsers.parser_manager import normalize_aleapp
from timeline.timeline_builder import build_timeline
from .aleapp_runner import _write_json_atomic


DEFAULT_WORKSPACE = Path("C:/AURIX-Cases")


class PostprocessingError(RuntimeError):
    """Normalization or timeline could not be completed safely."""


def _run_postprocessing(manifest_path: Path, *, reprocess: bool = False) -> dict:
    """Use a completed ALEAPP report without changing source evidence/manifest.

    Stores phase statuses in a separate file because normalization hashes the
    acquisition manifest as part of its provenance. The manifest must remain
    unchanged after that point.
    """
    manifest_path = Path(manifest_path).expanduser().resolve(strict=True)
    if manifest_path.name != "manifest.json":
        raise PostprocessingError("Expected a run/manifest.json file")
    run_dir = manifest_path.parent
    with manifest_path.open("r", encoding="utf-8") as stream:
        case = json.load(stream)
    analysis = case.get("analysis")
    if (not isinstance(analysis, dict)
            or analysis.get("tool") != "ALEAPP"
            or analysis.get("status") != "completed"):
        raise PostprocessingError("Cannot postprocess: ALEAPP status is not completed")
    for key in ("case_id", "run_id"):
        if not isinstance(case.get(key), str) or not case[key].strip():
            raise PostprocessingError("Manifest missing " + key)

    report_root = run_dir / "aleapp-report"
    if not report_root.is_dir() or report_root.is_symlink():
        raise PostprocessingError("Expected ALEAPP report directory not found or is a link")
    report_root = report_root.resolve(strict=True)
    if report_root.parent != run_dir:
        raise PostprocessingError("ALEAPP report must be inside the run directory")
    reports = sorted(p for p in report_root.iterdir()
                     if p.name.startswith("ALEAPP_Output_") and p.is_dir() and not p.is_symlink())
    if len(reports) != 1:
        raise PostprocessingError(
            f"Expected exactly one ALEAPP_Output_* directory, found {len(reports)}"
        )
    aleapp_output = reports[0].resolve(strict=True)
    if aleapp_output.parent != report_root:
        raise PostprocessingError("ALEAPP report unexpectedly resolves outside the case")
    if not (aleapp_output / "_TSV Exports").is_dir():
        raise PostprocessingError("ALEAPP report is missing _TSV Exports")

    tag = ("-reprocess-" + uuid.uuid4().hex[:12]) if reprocess else ""
    normalized_dir = run_dir / ("normalized" + tag)
    timeline_dir = run_dir / ("timeline" + tag)
    status_path = run_dir / ("postprocessing_status" + tag + ".json")
    if any(p.exists() or p.is_symlink() for p in (normalized_dir, timeline_dir, status_path)):
        raise PostprocessingError(
            "Postprocessing output already exists. Use 'reprocess' to create fresh "
            "outputs without overwriting the previous ones."
        )
    status = {
        "case_id": case["case_id"], "run_id": case["run_id"],
        "mode": "reprocess" if reprocess else "automatic",
        "aleapp_output": str(aleapp_output),
        "normalized_output": str(normalized_dir),
        "timeline_output": str(timeline_dir),
        "status": "running", "normalization": "pending", "timeline": "pending",
        "caveat": "Source ALEAPP plugin-level failures are not independently verified by this step",
    }
    _write_json_atomic(status_path, status)
    try:
        status["normalization"] = "running"
        _write_json_atomic(status_path, status)
        print("Starting artifact normalization...", flush=True)
        normalized = normalize_aleapp(
            aleapp_output=aleapp_output,
            manifest_path=manifest_path,
            output=normalized_dir,
        )
        status["normalization"] = ("completed" if normalized["rows_rejected"] == 0
                                   else "completed_with_rejections")
        status["normalized_records"] = normalized["records_normalized"]
        status["normalization_rejected_rows"] = normalized["rows_rejected"]
        _write_json_atomic(status_path, status)
        print(f"Normalization: {normalized['records_normalized']:,} records; "
              f"{normalized['rows_rejected']:,} rejected rows", flush=True)
        if normalized["rows_rejected"]:
            raise PostprocessingError(
                "Normalization rejected rows; inspect normalization_errors.jsonl "
                "and correct mappings before building the timeline"
            )

        status["timeline"] = "running"
        _write_json_atomic(status_path, status)
        print("Starting strict raw forensic timeline...", flush=True)
        timeline = build_timeline(input_dir=normalized_dir, output=timeline_dir)
        status["timeline"] = "completed"
        status["timeline_events"] = timeline["timeline_events"]
        status["status"] = "completed"
        _write_json_atomic(status_path, status)
        print(f"Raw timeline: {timeline['timeline_events']:,} entries", flush=True)
        print("Postprocessing status:", status_path, flush=True)
        return status
    except Exception as exc:
        status["status"] = "failed"
        if status["normalization"] == "running":
            status["normalization"] = "failed"
        if status["timeline"] == "running":
            status["timeline"] = "failed"
        status["error_type"] = type(exc).__name__
        status["error_message"] = str(exc)
        _write_json_atomic(status_path, status)
        raise PostprocessingError(
            f"Postprocessing failed ({type(exc).__name__}): {exc}. "
            f"Acquisition/ALEAPP outputs were preserved. See {status_path}"
        ) from exc


def main(argv=None):

    parser = argparse.ArgumentParser(
        description="AURIX selective forensic acquisition"
    )

    # The application supports two evidence source types.
    sub = parser.add_subparsers(
        dest="mode",
        required=True
    )

    # Post-analysis, opt-in deduplication of copied ALEAPP staging artifacts.
    dedup = sub.add_parser(
        "dedup-report",
        help="Check or hard-link SHA-256 identical ALEAPP staged aliases, after analysis stops"
    )
    dedup.add_argument("--output", type=Path, required=True,
                       help="Finished ALEAPP_Output_* directory inside case aleapp-report")
    dedup.add_argument("--apply", action="store_true",
                       help="Actually hard-link verified output duplicates (default is dry-run)")


    # Rebuild derived outputs from an existing successful ALEAPP run.
    # No ADB, acquisition, or ALEAPP execution is involved.
    reprocess = sub.add_parser(
        "reprocess",
        help="Normalize and rebuild timeline from an existing successful case run"
    )
    reprocess.add_argument(
        "--run-dir", required=True, type=Path,
        help="Existing run-*/ directory containing manifest.json and aleapp-report/"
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

        command.add_argument(
            "--aleapp-input-mode", choices=["full", "candidate-view"], default="full",
            help="full=ALEAPP reads supplied extraction; candidate-view=limited, staged, hash-verified triage"
        )
        command.add_argument(
            "--aleapp-categories", type=str,
            help="Comma-separated AURIX categories for candidate-view mode only"
        )
        command.add_argument(
            "--aleapp-input-max-mb", type=int, default=2048,
            help="Maximum logical MiB staged in candidate-view mode (default: 2048)"
        )
        command.add_argument(
            "--aleapp-profile", type=Path,
            help="Optional ALEAPP .alprofile to restrict enabled parsers"
        )
        command.add_argument(
            "--aleapp-max-output-mb", type=int, default=0,
            help="Optional output budget in MiB; 0 disables the cap (default: unlimited)"
        )
        command.add_argument(
            "--aleapp-min-free-mb", type=int, default=4096,
            help="Stop ALEAPP when free disk space drops below this (default: 4096 MiB)"
        )
        command.add_argument(
            "--aleapp-timeout-seconds", type=int, default=0,
            help="Optional ALEAPP runtime cap in seconds; 0 means no timeout (default: unlimited)"
        )
        command.add_argument(
            "--aleapp-monitor-seconds", type=float, default=10,
            help="Output and free-space polling interval (default: 10 seconds)"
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

    if args.mode == "dedup-report":
        try:
            summary = deduplicate_report(args.output, apply=args.apply)
            print("ALEAPP staged alias report:", "APPLIED" if args.apply else "DRY RUN")
            print("Matching paths:", summary.matching_relative_paths)
            print("Full-hash and metadata verified pairs:", summary.eligible_verified_pairs)
            print("Potential savings (MiB):", round(summary.bytes_potentially_saved / 1048576, 2))
            print("Pairs hard-linked:", summary.pairs_hardlinked)
            print("Bytes logically deduplicated (MiB):", round(summary.bytes_saved / 1048576, 2))
            print("Skipped metadata/content mismatches:",
                  summary.skipped_metadata, summary.skipped_different_content)
            print("Errors:", summary.errors)
            if not args.apply:
                print("No files modified. Pass --apply only after confirming ALEAPP has stopped.")
            return
        except (OSError, AleappError, ValueError) as error:
            parser.exit(1, "Report deduplication failed (" + type(error).__name__
                        + "): " + str(error) + "\n")

    if args.mode == "reprocess":
        try:
            run_dir = args.run_dir.expanduser().resolve(strict=True)
            if not run_dir.is_dir():
                raise PostprocessingError("--run-dir must be an existing directory")
            _run_postprocessing(run_dir / "manifest.json", reprocess=True)
            return
        except (OSError, ValueError, PostprocessingError, json.JSONDecodeError) as error:
            parser.exit(1, "AURIX reprocessing failed: " + str(error) + "\n")

    if args.aleapp_input_max_mb <= 0:
        parser.error("ALEAPP candidate-view maximum input must be positive")
    if args.aleapp_input_mode == "candidate-view":
        if args.mode != "import" or not (args.with_aleapp or args.aleapp_path):
            parser.error("candidate-view requires import mode and ALEAPP enabled")
    if args.aleapp_categories and args.aleapp_input_mode != "candidate-view":
        parser.error("--aleapp-categories requires --aleapp-input-mode candidate-view")
    selected_categories = None
    if args.aleapp_categories:
        selected_categories = {c.strip() for c in args.aleapp_categories.split(",")}
        if not selected_categories or any(c not in CATEGORIES for c in selected_categories):
            parser.error("Invalid category in --aleapp-categories. Valid: " + ",".join(CATEGORIES))

    # Check resource limits before processing.
    if args.max_file_mb <= 0 or args.max_total_mb <= 0:
        parser.error("Size limits must be positive")

    if (args.aleapp_max_output_mb < 0 or args.aleapp_min_free_mb < 0
            or args.aleapp_timeout_seconds < 0 or args.aleapp_monitor_seconds <= 0):
        parser.error("ALEAPP output/time limits must be nonnegative; monitor interval must be positive")
    if args.aleapp_profile and not (args.with_aleapp or args.aleapp_path):
        parser.error("--aleapp-profile requires --with-aleapp or --aleapp-path")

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
            print("Managed ALEAPP verified and ready.", flush=True)
            aleapp = AleappRunner(
                executable,
                tool_version="v" + ALEAPP_VERSION,
                distribution_sha256=installer.distribution_sha256
            )

        elif args.aleapp_path is not None:
            aleapp = AleappRunner(args.aleapp_path)

        if args.mode == "import":
            print("Discovering and hashing candidate files (no source copies)...", flush=True)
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

        print("Acquisition manifest ready:", manifest, flush=True)
        if aleapp is not None:
            run_directory = manifest.parent
            source_directory = (
                args.source if args.mode == "import"
                else run_directory / "collected"
            )
            input_integrity_scope = "candidate_baselines_only_not_all_aleapp_inputs"
            # These candidate baselines are important but NOT exhaustive:
            # ALEAPP's filesystem parser may consume additional input files.
            snapshot = json.loads(manifest.read_text(encoding="utf-8"))
            incomplete = snapshot.get("scan_status") == "incomplete"
            candidate_failures = sum(
                rec.get("status") in {"failed", "skipped_budget", "skipped_size_limit"}
                for rec in snapshot["records"]
            )
            linked_entries = snapshot.get("scan_details", {}).get("excluded_links", 0)
            if incomplete or candidate_failures or not snapshot["records"] or linked_entries:
                attach_analysis_state(
                    manifest, "blocked_by_incomplete_inventory",
                    detail=("Scan incomplete, linked paths excluded, no candidate files, "
                            "or candidate files are not hashed/collected")
                )
                raise AleappError(
                    "Candidate inventory incomplete, has linked paths, "
                    "or contains failed/skipped files; "
                    "review the manifest before analysis"
                )
            if args.aleapp_input_mode == "candidate-view":
                print("Building limited hash-verified ALEAPP input view...", flush=True)
                try:
                    view_result = build_candidate_view(
                        manifest, args.source, categories=selected_categories,
                        max_input_mb=args.aleapp_input_max_mb
                    )
                except (CandidateViewError, IntegrityError, OSError, ValueError) as error:
                    attach_analysis_state(manifest, "candidate_view_failed", detail=type(error).__name__)
                    raise CandidateViewError("Candidate input view could not be verified: " + str(error)) from error
                source_directory = view_result.path
                input_integrity_scope = "all_staged_candidate_view_files_verified_not_full_extraction"
                view_data = json.loads(manifest.read_text(encoding="utf-8"))
                view_data["aleapp_input_view"] = view_result.report
                view_data.setdefault("warnings", []).append(
                    "ALEAPP candidate-view triage omits any files not selected by AURIX; "
                    "artifact completeness is NOT established"
                )
                from .aleapp_runner import _write_json_atomic
                _write_json_atomic(manifest, view_data)
                print(f"LIMITED TRIAGE: {view_result.report['staged_files']} verified input files; "
                      f"{view_result.report['hardlinked_working_alias_files']} working alias links, "
                      f"{view_result.report['physically_copied_bytes']/1048576:.1f} MiB copied. "
                      "Some ALEAPP parser dependencies may be missing.", flush=True)
            else:
                print(
                    "WARNING: ALEAPP receives the full supplied extraction (or collected USB subset). "
                    "The hashed candidate inventory is NOT full parser-input integrity coverage.",
                    flush=True
                )
            attach_analysis_state(
                manifest, "preparing",
                detail=("Limited triage input view; not full extraction" if
                        args.aleapp_input_mode == "candidate-view" else
                        "ALEAPP can read additional files not covered by AURIX candidate hashes")
            )
            size_text = (f"{args.aleapp_max_output_mb} MiB" if
                         args.aleapp_max_output_mb else "NONE (unlimited)")
            timeout_text = (f"{args.aleapp_timeout_seconds} seconds" if
                            args.aleapp_timeout_seconds else "NONE (unlimited)")
            print(
                f"Running ALEAPP; output limit {size_text}, timeout {timeout_text}; "
                f"minimum free disk {args.aleapp_min_free_mb} MiB. "
                "Progress file: " + str(run_directory / "aleapp_progress.json"),
                flush=True
            )
            try:
                result = aleapp.run(
                    source_directory,
                    run_directory / "aleapp-report",
                    timeout_seconds=args.aleapp_timeout_seconds,
                    max_output_mb=args.aleapp_max_output_mb,
                    min_free_mb=args.aleapp_min_free_mb,
                    monitor_seconds=args.aleapp_monitor_seconds,
                    profile_path=args.aleapp_profile,
                    parser_input_integrity_scope=input_integrity_scope,
                    progress_callback=lambda state: print(
                        f"ALEAPP {state['status']}: "
                        f"{state['elapsed_seconds']:.0f}s elapsed, "
                        f"{state['output_mb']:.1f} MiB written, "
                        f"{state['output_files']} files, "
                        f"{state['free_disk_mb']:.0f} MiB free",
                        flush=True
                    )
                )
            except (AleappError, OSError, ValueError) as error:
                attach_analysis_state(manifest, "setup_or_monitor_failed", detail=type(error).__name__)
                raise
            attach_analysis_result(manifest, result)
            # Compare the *selected* candidate hashes before/after analysis.
            # This detects many changes but does not provide an atomic snapshot.
            consistency = verify_candidate_baselines(
                manifest,
                source=args.source if args.mode == "import" else None
            )
            print("ALEAPP status:", result.status)
            print("ALEAPP report:", run_directory / "aleapp-report")
            print("Post-analysis candidate hashes:", consistency["matched"],
                  "matched;", consistency["changed_or_unavailable"], "changed/unavailable")

        # Read the generated manifest and display a short summary.
        data = json.loads(
            manifest.read_text(encoding="utf-8")
        )

        statuses = {}

        for record in data["records"]:
            status = record["status"]
            statuses[status] = statuses.get(status, 0) + 1

        print("Manifest:", manifest)

        print("Selected candidate files:", len(data["records"]))
        print("Statuses:", statuses)

        print("Warnings:", len(data["warnings"]))

        print(
            "Review manifest warnings before interpreting results."
        )

        if aleapp is not None and (result.status != "completed"
                or consistency["changed_or_unavailable"]):
            parser.exit(
                1,
                "ALEAPP run incomplete or candidate integrity changed; see "
                + str(run_directory / "aleapp-report" / "aleapp.log")
                + "\n"
            )

        # Only process a successfully completed ALEAPP run with unchanged
        # selected candidate hashes. Do not modify the acquisition manifest:
        # its SHA-256 is included in the normalization provenance.
        if aleapp is not None:
            _run_postprocessing(manifest)

    except (
        OSError,
        AleappError,
        AleappInstallError,
        CandidateViewError,
        IntegrityError,
        PhoneError,
        PostprocessingError,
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
