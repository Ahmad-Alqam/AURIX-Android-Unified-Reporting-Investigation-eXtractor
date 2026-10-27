
"""Read-only Android dataset import with explicit scan reporting."""

from pathlib import Path

from integrity.integrity_verification import (
    IntegrityError,
    sha256_file
)

from .artifact_discovery import (
    CATEGORIES,
    ScanReport,
    discover_directory,
    validate_directory
)

from .acquisition_manifest import (
    new_run,
    write_manifest
)


# Supported labels describing the supplied extraction.
ALLOWED_SCOPES = {
    "unknown_directory",
    "android_data_directory",
    "other_extracted_directory"
}


def import_dataset(
    source: Path,
    workspace: Path,
    case_id: str,
    max_file_mb: int = 256,
    max_total_mb: int = 2048,
    acquisition_scope: str = "unknown_directory",
    *,
    run_inventory: bool = True
) -> Path:
    """
    Record an imported dataset, optionally discovering and hashing files.

    The original dataset is not modified or duplicated.
    Scan failures are retained in the acquisition manifest.
    """

    if max_file_mb <= 0 or max_total_mb <= 0:
        raise ValueError("Size limits must be positive")

    if acquisition_scope not in ALLOWED_SCOPES:
        raise ValueError("Unsupported acquisition scope")

    source = Path(source)

    validate_directory(source)

    # Create a separate processing workspace.
    run = new_run(
        workspace,
        case_id,
        source=source
    )

    if not run_inventory:
        return write_manifest(
            run,
            "imported_directory",
            [],
            [
                "AURIX artifact discovery and hashing were skipped; "
                "see the ALEAPP report for parsed artifacts."
            ],
            acquisition_scope=acquisition_scope,
            scan_status="not_performed",
            integrity_scope="not_computed_by_aurix",
            device_info_status="not_assessed",
            scan_details={
                "artifact_inventory": "delegated_to_aleapp"
            },
            scope_note=(
                "AURIX did not inventory or hash source files. "
                "ALEAPP analyzed the supplied extraction."
            )
        )

    records = []
    warnings = []
    seen = set()

    # Shared scan report is updated during directory discovery.
    scan = ScanReport()

    remaining = max_total_mb * 1024 * 1024
    single_limit = max_file_mb * 1024 * 1024

    try:
        for path, relative, categories in discover_directory(
            source,
            report=scan
        ):

            seen.update(categories)

            record = {
                "source_path": relative,
                "categories": categories,
                "status": "failed"
            }

            try:
                size_before = path.stat().st_size

                # Enforce the total amount of data to be hashed.
                if size_before > remaining:
                    record["status"] = "skipped_budget"

                else:
                    # Hash only this selected candidate file.
                    digest, size = sha256_file(
                        path,
                        min(single_limit, remaining)
                    )

                    remaining -= size

                    record.update(
                        status="hashed_baseline",
                        sha256=digest,
                        size_bytes=size,
                        verification="no_independent_reference"
                    )

            except (OSError, IntegrityError) as error:
                # Avoid exposing raw operating-system errors.
                record["reason"] = type(error).__name__

            records.append(record)

    except (OSError, IntegrityError) as error:
        # Catch failures that prevent the discovery scan from finishing.
        scan.record_error(
            type(error).__name__,
            "."
        )

    # Do not hide incomplete directory scans.
    if scan.status == "incomplete":
        warnings.append(
            "Directory scan incomplete; some files may be unexamined"
        )

    if scan.excluded_links:
        warnings.append(
            f"Excluded {scan.excluded_links} "
            "symbolic links/reparse points"
        )

    # Missing categories must be interpreted in scan context.
    for category in CATEGORIES:

        if category not in seen:

            if scan.status == "completed":
                warning = "No candidate discovered for: "
            else:
                warning = (
                    "No candidate observed in scanned portion for: "
                )

            warnings.append(warning + category)

    # Report device information separately.
    if "device_info" in seen:
        device_info_status = "candidate_discovered"

    elif scan.status == "completed":
        device_info_status = "not_discovered"

    else:
        device_info_status = "unknown_scan_incomplete"

    # Persist the manifest, including completeness and scope.
    return write_manifest(
        run,
        "imported_directory",
        records,
        warnings,

        acquisition_scope=acquisition_scope,

        scan_status=scan.status,

        integrity_scope="discovered_candidate_files_only",

        device_info_status=device_info_status,

        scan_details={
            "entries_seen": scan.entries_seen,
            "excluded_links": scan.excluded_links,
            "error_count": scan.error_count,
            "limit_reached": scan.limit_reached,
            "errors": scan.errors
        }
    )
