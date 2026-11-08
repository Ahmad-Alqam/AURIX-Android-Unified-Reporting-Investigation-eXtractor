
"""AURIX Android acquisition and reporting command line."""

import argparse
import json
import shutil
import tempfile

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
from .source_consistency import verify_candidate_baselines, _safe_candidate
from .phone_collector import PhoneCollector, PhoneError, collectable_phone_path
from integrity.integrity_verification import IntegrityError, sha256_file
from parsers.parser_manager import normalize_aleapp
from timeline.timeline_builder import build_timeline
from .aleapp_runner import _write_json_atomic


DEFAULT_WORKSPACE = Path("C:/AURIX-Cases")


class PostprocessingError(RuntimeError):
    """Normalization or timeline could not be completed safely."""


def _verified_usb_subset(manifest_path: Path, snapshot: dict) -> dict:
    """Verify every captured USB file BEFORE allowing ALEAPP to read a partial set.

    Missing/failed phone files are NOT treated as acquired, while every
    successfully collected file must still pass SHA-256 and path checks.
    Fail closed if the local collected set was changed or its paths are unsafe.
    """
    run = Path(manifest_path).parent
    if snapshot.get("source_type") != "rooted_usb":
        raise AleappError("USB input manifest has an unexpected source type")

    records = snapshot.get("records")
    if not isinstance(records, list) or not records:
        raise AleappError("USB acquisition produced no candidate records")

    accepted = {"collected", "failed", "excluded_size_policy"}
    if any(not isinstance(row, dict) or row.get("status") not in accepted
           for row in records):
        raise AleappError("USB manifest contains an unsupported candidate status")

    verified = 0
    partial = 0
    for row in records:
        if row["status"] != "collected":
            partial += 1
            continue

        source = row.get("source_path")
        relative = row.get("local_path")
        digest = row.get("sha256")
        expected_size = row.get("size_bytes")
        if (not isinstance(source, str) or not collectable_phone_path(source)
                or not isinstance(relative, str)
                or relative != "collected/" + source.lstrip("/")
                or not isinstance(digest, str)
                or len(digest) != 64
                or any(c not in "0123456789abcdefABCDEF" for c in digest)
                or isinstance(expected_size, bool)
                or not isinstance(expected_size, int) or expected_size < 0):
            raise AleappError("USB manifest contains invalid collected-file metadata")
        try:
            source_file = _safe_candidate(run, relative)
            actual_hash, actual_size = sha256_file(source_file, expected_size)
        except (IntegrityError, OSError, ValueError) as error:
            raise AleappError("Captured USB evidence failed pre-analysis integrity verification"
                              ) from error
        if actual_hash.lower() != digest.lower() or actual_size != expected_size:
            raise AleappError("Captured USB evidence hash or size does not match manifest")
        verified += 1

    if not verified:
        raise AleappError("USB acquisition has no successfully verified collected files")
    return {"verified_collected": verified, "not_collected": partial,
            "partial": bool(partial) or snapshot.get("scan_status") == "incomplete"}


def _reprocess_in_place(*, run_dir: Path, manifest_path: Path,
                        aleapp_output: Path, case: dict) -> dict:
    """Rebuild into normal directories, never creating permanent per-fix folders.

    ALEAPP source and acquisition manifest are read-only. New normalized and
    timeline outputs are validated in a temporary sibling BEFORE existing
    outputs are renamed. On a handled publishing failure we restore both
    previous directories. Temporary rollback data is retained if restoration
    itself fails, so recovery remains possible.
    """
    current_normalized = run_dir / "normalized"
    current_timeline = run_dir / "timeline"
    status_path = run_dir / "postprocessing_status.json"
    for location in (current_normalized, current_timeline):
        if location.is_symlink() or (location.exists() and not location.is_dir()):
            raise PostprocessingError("Unexpected output directory type or symlink: " + str(location))
    if status_path.is_symlink() or (status_path.exists() and not status_path.is_file()):
        raise PostprocessingError("Unexpected status file type or symlink: " + str(status_path))

    prior_status = {}
    if status_path.is_file():
        with status_path.open("r", encoding="utf-8") as stream:
            prior_status = json.load(stream)
        if not isinstance(prior_status, dict):
            raise PostprocessingError("Postprocessing status must be a JSON object")

    workspace = Path(tempfile.mkdtemp(prefix=".aurix-reprocess-", dir=str(run_dir)))
    new_norm, new_timeline = workspace / "normalized", workspace / "timeline"
    old_norm, old_timeline = workspace / "previous-normalized", workspace / "previous-timeline"
    publish_complete = False
    try:
        print("Rebuilding normalized records from existing ALEAPP exports...", flush=True)
        normalized = normalize_aleapp(aleapp_output=aleapp_output,
                                     manifest_path=manifest_path, output=new_norm)
        if normalized["rows_rejected"]:
            raise PostprocessingError(
                "Normalization rejected rows; previous outputs were preserved"
            )
        print("Rebuilding forensic timeline...", flush=True)
        timeline = build_timeline(input_dir=new_norm, output=new_timeline)
        # Provenance should point to the final installed path, not the
        # temporary staging path that will be removed after publication.
        timeline_provenance = new_timeline / "timeline_provenance.json"
        provenance = json.loads(timeline_provenance.read_text(encoding="utf-8"))
        provenance["normalized_directory"] = str(current_normalized)
        timeline_provenance.write_text(json.dumps(provenance, indent=2, ensure_ascii=False) + "\n",
                                       encoding="utf-8")

        status = dict(prior_status)  # retain independent Gemini state
        status.update({
            "case_id": case["case_id"], "run_id": case["run_id"],
            "mode": "reprocess", "aleapp_output": str(aleapp_output),
            "normalized_output": str(current_normalized),
            "timeline_output": str(current_timeline),
            "status": "completed", "normalization": "completed", "timeline": "completed",
            "normalized_records": normalized["records_normalized"],
            "normalization_rejected_rows": 0,
            "timeline_events": timeline["timeline_events"],
            "caveat": "Source ALEAPP plugin-level failures are not independently verified by this step",
        })
        moved_old_norm = moved_old_timeline = moved_new_norm = moved_new_timeline = False
        try:
            if current_normalized.exists():
                current_normalized.rename(old_norm)
                moved_old_norm = True
            if current_timeline.exists():
                current_timeline.rename(old_timeline)
                moved_old_timeline = True
            new_norm.rename(current_normalized)
            moved_new_norm = True
            new_timeline.rename(current_timeline)
            moved_new_timeline = True
            _write_json_atomic(status_path, status)
            publish_complete = True
        except Exception:
            # Restore original output directories if publishing fails.
            try:
                if moved_new_timeline:
                    current_timeline.rename(new_timeline)
                if moved_new_norm:
                    current_normalized.rename(new_norm)
                if moved_old_timeline:
                    old_timeline.rename(current_timeline)
                if moved_old_norm:
                    old_norm.rename(current_normalized)
            except Exception as rollback_error:
                raise PostprocessingError(
                    "Publishing failed and rollback could not finish. Recover outputs "
                    f"from {workspace}: {rollback_error}"
                ) from rollback_error
            raise
        print(f"Normalization: {normalized['records_normalized']:,} records; 0 rejected", flush=True)
        print(f"Timeline: {timeline['timeline_events']:,} events", flush=True)
        print("Updated:", current_normalized, "and", current_timeline, flush=True)
        return status
    finally:
        # A failed rollback retains workspace to avoid destroying last good outputs.
        if publish_complete or (
            not old_norm.exists() and not old_timeline.exists()
        ):
            shutil.rmtree(workspace)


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

    if reprocess:
        return _reprocess_in_place(run_dir=run_dir, manifest_path=manifest_path,
                                   aleapp_output=aleapp_output, case=case)
    tag = ""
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



def _run_automatic_image_phase(manifest_path: Path, *, evidence_root: Path | None = None,
                               postprocessing_status_path: Path | None = None) -> dict:
    """Run only the authorized, resumable Gemini image stage.

    The ALEAPP report, acquisition manifest, normalization and timeline are not
    modified. No legacy local model is imported or used.
    """
    from image_analysis.gemini_stage import run_gemini_stage

    run = Path(manifest_path).parent.resolve(strict=True)
    summary_status = (Path(postprocessing_status_path) if postprocessing_status_path is not None
                      else run / "postprocessing_status.json")
    if summary_status.is_file():
        previous = json.loads(summary_status.read_text(encoding="utf-8"))
        previous["image_analysis"] = "running"
        previous["pipeline_status"] = "running"
        _write_json_atomic(summary_status, previous)
    try:
        print("Starting cloud Gemini Image Analysis (free-tier, resumable)...", flush=True)
        result = run_gemini_stage(run_dir=run, evidence_root=evidence_root)
        if summary_status.is_file():
            previous = json.loads(summary_status.read_text(encoding="utf-8"))
            previous["image_analysis"] = result["status"]
            previous["pipeline_status"] = result["status"]
            previous["image_cloud_output"] = str(run / result["output_names"]["cloud"])
            previous["image_stage_status"] = str(run / "image-auto-gemini-status.json")
            _write_json_atomic(summary_status, previous)
        print("Image Analysis result:", result["status"], "(unverified AI leads)", flush=True)
        return result
    except Exception as exc:
        if summary_status.is_file():
            previous = json.loads(summary_status.read_text(encoding="utf-8"))
            previous["image_analysis"] = "failed"
            previous["pipeline_status"] = "failed"
            previous["image_error_type"] = type(exc).__name__
            previous["image_error_message"] = str(exc)[:300]
            _write_json_atomic(summary_status, previous)
        raise PostprocessingError("Gemini image stage failed; ALEAPP/normalization/timeline preserved: "
                                  + str(exc)) from exc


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

    # Reuse the existing GEMINI stage without re-running ALEAPP or postprocessing.
    resume_image = sub.add_parser(
        "resume-image", help="View/resume Gemini stage only (no acquisition, ALEAPP or parsing)"
    )
    resume_image.add_argument("--run-dir", type=Path, required=True)
    resume_image.add_argument("--evidence-root", type=Path,
                              help="Original Android extraction root, required for imports")
    resume_image.add_argument("--report-only", action="store_true",
                              help="Rebuild local partial gallery without making cloud requests")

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

    usb.add_argument(
        "--strict-usb-inventory", action="store_true",
        help="Block ALEAPP if any candidate was not acquired or a scan is incomplete"
    )

    recover_usb = sub.add_parser(
        "analyze-collected-usb",
        help="Resume ALEAPP on existing SHA-256 verified USB captures; no phone transfer"
    )
    recover_usb.add_argument(
        "--run-dir", required=True, type=Path,
        help="Existing blocked run-*/ with manifest.json and collected/"
    )
    recover_usb.add_argument(
        "--strict-usb-inventory", action="store_true",
        help="Block ALEAPP if the earlier USB acquisition was incomplete"
    )

    # Shared ALEAPP resource controls for import, phone capture, and recovery.
    for command in (imported, usb, recover_usb):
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
            required=(command is not recover_usb)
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

    if args.mode == "resume-image":
        try:
            from image_analysis.gemini_stage import run_gemini_stage
            result = run_gemini_stage(run_dir=args.run_dir,
                                      evidence_root=args.evidence_root,
                                      report_only=args.report_only)
            if not args.report_only:
                status_file = args.run_dir / "postprocessing_status.json"
                if status_file.is_file():
                    previous = json.loads(status_file.read_text(encoding="utf-8"))
                    previous["image_analysis"] = result["status"]
                    previous["pipeline_status"] = result["status"]
                    previous["image_cloud_output"] = str(args.run_dir / result["output_names"]["cloud"])
                    previous["image_stage_status"] = str(args.run_dir / "image-auto-gemini-status.json")
                    _write_json_atomic(status_file, previous)
            return
        except Exception as error:
            parser.exit(1, "Gemini view/resume failed (" + type(error).__name__
                        + "): " + str(error) + "\n")

    if args.mode == "reprocess":
        try:
            run_dir = args.run_dir.expanduser().resolve(strict=True)
            if not run_dir.is_dir():
                raise PostprocessingError("--run-dir must be an existing directory")
            # Rebuild the existing normalization/timeline directories in place.
            # Gemini results remain independent and are never rerun.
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

    # Require explicit authorization for NEW USB collection. Recovery never
    # connects to a device and only consumes an existing acquired case.
    if args.mode == "usb" and not args.authorized:
        parser.error("USB collection requires --authorized")
    if args.mode == "analyze-collected-usb":
        if not (args.with_aleapp or args.aleapp_path):
            parser.error("analyze-collected-usb requires --with-aleapp or --aleapp-path")
        if args.run_dir.is_symlink():
            parser.error("Existing run must not be a symbolic link")
        try:
            args.run_dir = args.run_dir.expanduser().resolve(strict=True)
        except OSError as error:
            parser.error("Existing run directory is unavailable: " + str(error))
        if not args.run_dir.is_dir() or not args.run_dir.name.startswith("run-"):
            parser.error("--run-dir must point to a valid existing run-* directory")
        args.workspace = args.run_dir.parent.parent

    # Fail early BEFORE a potentially 30+ minute ALEAPP run if free cloud
    # configuration is missing. Never send a forensic file during preflight.
    if args.with_aleapp or args.aleapp_path:
        from image_analysis.gemini_cloud import (
            GeminiValidationError, load_configuration, require_upload_authorization
        )
        try:
            require_upload_authorization(load_configuration(Path(__file__).resolve().parent.parent))
        except GeminiValidationError as error:
            parser.exit(2, "Gemini preflight failed (no upload attempted): "
                        + str(error) + "\n")
        print("Gemini configuration ready (Free Tier confirmation is user-supplied).", flush=True)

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

        elif args.mode == "usb":
            collector = PhoneCollector(args.adb_path)
            manifest = collector.collect(
                args.workspace,
                args.case_id,
                args.max_file_mb,
                args.max_total_mb
            )

        else:
            # Do not reacquire or overwrite anything from the phone.
            # The earlier blocked run has already been captured and hashed.
            manifest = args.run_dir / "manifest.json"
            if not manifest.is_file() or manifest.is_symlink():
                raise AleappError("Existing USB run is missing a safe manifest.json")
            saved = json.loads(manifest.read_text(encoding="utf-8"))
            if (saved.get("case_id") != args.run_dir.parent.name
                    or saved.get("run_id") != args.run_dir.name
                    or saved.get("source_type") != "rooted_usb"):
                raise AleappError("Existing USB run manifest identifiers/type mismatch")
            if any((args.run_dir / name).exists() or (args.run_dir / name).is_symlink()
                   for name in ("aleapp-report", "normalized", "timeline",
                                "postprocessing_status.json")):
                raise AleappError("Run already has ALEAPP/postprocessing outputs; "
                                  "refusing to overwrite. Use the existing results.")
            print("Resuming already collected USB subset (NO ADB transfer).", flush=True)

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
                rec.get("status") in {"failed", "skipped_budget", "skipped_size_limit",
                                      "excluded_size_policy"}
                for rec in snapshot["records"]
            )
            linked_entries = snapshot.get("scan_details", {}).get("excluded_links", 0)
            usb_subset = None
            blocked = bool(linked_entries) or not snapshot["records"]
            if args.mode in {"usb", "analyze-collected-usb"} and not blocked:
                # A rooted phone is live and inherently selective. A few
                # volatile/unavailable app files must not discard thousands of
                # intact collected artifacts. NEVER infer complete coverage.
                usb_subset = _verified_usb_subset(manifest, snapshot)
                if args.strict_usb_inventory and (usb_subset["partial"] or incomplete):
                    blocked = True
            elif args.mode == "import":
                # Directory imports preserve their existing strict inventory gate.
                blocked = blocked or incomplete or bool(candidate_failures)

            if blocked:
                attach_analysis_state(
                    manifest, "blocked_by_incomplete_inventory",
                    detail=("Incomplete or unsafe candidate inventory; strict import/USB "
                            "rules prevent analysis")
                )
                raise AleappError(
                    "Candidate inventory incomplete or unsafe; "
                    "inspect collected and failed records in manifest.json"
                )

            if usb_subset is not None:
                input_integrity_scope = "sha256_verified_captured_usb_files_only_not_full_device"
                if usb_subset["partial"]:
                    # Keep incompleteness visible in forensic provenance.
                    snapshot["analysis_input_coverage"] = {
                        "status": "partial_usb_subset",
                        **usb_subset,
                        "note": "Only verified acquired files are passed to ALEAPP. "
                                "Missing/unavailable candidates are not analyzed; "
                                "full device coverage is NOT established."
                    }
                    snapshot.setdefault("warnings", []).append(
                        "PARTIAL USB ACQUISITION: ALEAPP will parse only SHA-256 "
                        "verified collected files; missing/failed candidates remain "
                        "unacquired and are listed in manifest records."
                    )
                    _write_json_atomic(manifest, snapshot)
                    print(
                        "WARNING: PARTIAL USB acquisition. "
                        f"{usb_subset['verified_collected']} hash-verified files; "
                        f"{usb_subset['not_collected']} candidates not collected. "
                        "ALEAPP will analyze only the verified subset; "
                        "full-device coverage is NOT claimed.", flush=True)
                else:
                    print(
                        f"USB input verified: {usb_subset['verified_collected']} "
                        "collected file(s), SHA-256 matched.", flush=True)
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
            "Inspect manifest warnings before interpreting results."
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
            _run_automatic_image_phase(
                manifest,
                evidence_root=args.source if args.mode == "import" else None)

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
