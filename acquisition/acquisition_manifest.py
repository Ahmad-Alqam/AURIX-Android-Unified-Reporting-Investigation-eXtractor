
"""Create forensic acquisition manifests with scope and scan status."""

import json
import os
import re
import uuid

from datetime import datetime, timezone
from pathlib import Path

from integrity.integrity_verification import IntegrityError


def new_run(
    workspace: Path,
    case_id: str,
    source: Path | None = None
) -> Path:
    """Create a unique case processing directory."""

    # Prevent unsafe case identifiers from becoming path components.
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,48}", case_id):
        raise IntegrityError("Invalid case ID")

    workspace = Path(workspace).resolve()

    if source is not None:
        source = Path(source).resolve()

        # Prevent generated output being placed inside source data,
        # or using a source nested inside the workspace.
        if (
            workspace == source
            or workspace.is_relative_to(source)
            or source.is_relative_to(workspace)
        ):
            raise IntegrityError(
                "Source and workspace must not overlap"
            )

    # Never overwrite an earlier case run.
    run = (
        workspace
        / case_id
        / ("run-" + uuid.uuid4().hex[:12])
    )

    run.mkdir(parents=True, exist_ok=False)

    return run


def write_manifest(
    run: Path,
    source_type: str,
    records: list,
    warnings: list,
    *,
    acquisition_scope: str = "not_recorded",
    scan_status: str = "not_recorded",
    integrity_scope: str = "selected_candidate_files_only",
    device_info_status: str = "not_assessed",
    scan_details: dict | None = None,
    scope_note: str | None = None
) -> Path:
    """
    Save acquisition results with explicit scope information.

    Optional fields preserve compatibility with the phone collector,
    which still uses the original four-argument function call.

    'not_recorded' is intentional: we must not claim a completed
    scan when the caller has not supplied its scan status.
    """

    payload = {
        "schema_version": 2,

        "case_id": run.parent.name,
        "run_id": run.name,

        "recorded_at_utc": datetime.now(
            timezone.utc
        ).isoformat(),

        "source_type": source_type,

        # What kind of extraction was supplied?
        "acquisition_scope": acquisition_scope,

        # Was discovery completed without reported scan errors?
        "scan_status": scan_status,

        # Which files are covered by the hashes?
        "integrity_scope": integrity_scope,

        # Device information may not exist in a /data-only extraction.
        "device_info_status": device_info_status,

        # Counts and any scan errors.
        "scan_details": scan_details or {},

        "records": records,
        "warnings": warnings,

        "scope_note": scope_note or (
            "Only discovered, selected candidate files have been "
            "hashed. A baseline hash does not independently "
            "authenticate the dataset."
        )
    }

    target = run / "manifest.json"
    temp = run / "manifest.json.tmp"

    try:
        # Write the manifest to a temporary file first.
        with temp.open("x", encoding="utf-8") as output:

            json.dump(
                payload,
                output,
                ensure_ascii=False,
                indent=2
            )

            output.flush()
            os.fsync(output.fileno())

        # Replace the final manifest only after writing succeeds.
        os.replace(temp, target)

    finally:
        # Remove an incomplete temporary manifest if necessary.
        temp.unlink(missing_ok=True)

    return target
