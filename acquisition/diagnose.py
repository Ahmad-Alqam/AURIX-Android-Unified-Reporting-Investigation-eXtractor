"""Read-only acquisition diagnostics for an existing AURIX run.

python -m acquisition.diagnose --run-dir "<run-...>"
This never reconnects to, re-scans, or changes the phone or original run.
"""
from __future__ import annotations
import argparse
from collections import Counter
import json
from pathlib import Path


def inspect(run_dir: str | Path) -> dict:
    run = Path(run_dir).expanduser().resolve()
    if not run.is_dir() or not run.name.startswith("run-"):
        raise ValueError("Expected an existing run-* directory")
    path = run / "manifest.json"
    if not path.is_file() or path.is_symlink():
        raise ValueError("Acquisition manifest.json is missing or unsafe")
    manifest = json.loads(path.read_text(encoding="utf-8"))
    records = manifest.get("records", [])
    if not isinstance(records, list):
        raise ValueError("Invalid acquisition records")
    post = manifest.get("post_analysis_integrity") or {}
    counts = Counter(str(r.get("status") or "unknown") for r in records if isinstance(r, dict))
    failures = Counter(str(r.get("reason") or "unspecified") for r in records
                       if isinstance(r, dict) and r.get("status") == "failed")
    problems = [str(v) for v in manifest.get("warnings", []) if isinstance(v, str)]
    failed_candidates = []
    for r in records:
        if not isinstance(r, dict) or r.get("status") != "failed":
            continue
        detail = " ".join(str(r.get("failure_detail") or "").split())[:220]
        reason = str(r.get("reason") or "unknown")
        path_hint = str(r.get("source_path") or "")[:480]
        failed_candidates.append({
            "source_path": path_hint, "reason": reason,
            "failure_detail": detail,
            "integrity_failure": any(x in detail.casefold() for x in
                                     ("hash does not match", "changed between source hash",
                                      "sha-256 unavailable", "changed size")),
            "capture_attempts": r.get("capture_attempts", 1),
        })
    change_count = int(post.get("changed_or_unavailable") or 0)
    uncovered = int(post.get("uncovered_candidate_records") or 0)
    return {
        "case_id": manifest.get("case_id"), "run_id": manifest.get("run_id"),
        "scan_status": manifest.get("scan_status"),
        "record_status_counts": dict(counts),
        "failed_reasons": dict(failures),
        "failed_candidates": failed_candidates,
        "warning_notice_count": len(problems),
        "failed_candidate_count": len(failed_candidates),
        "scan_details": manifest.get("scan_details") or {},
        "warnings": problems,
        "collected_sha256_matched": int(post.get("matched") or 0),
        "collected_sha256_changed_or_unavailable": change_count,
        "excluded_or_unhashed_candidate_records": uncovered,
        "integrity_interpretation": (
            "HASH_MISMATCH_OR_UNAVAILABLE" if change_count else
            "VERIFIED_COLLECTED_SUBSET_PARTIAL_COVERAGE" if uncovered else
            "ALL_BASELINED_CANDIDATES_MATCHED"
        ),
        "note": "Selective live acquisition is not a complete device image. "
                "Warnings are preserved; this diagnostic does not rewrite evidence.",
    }


def main(argv=None):
    p = argparse.ArgumentParser(description="Inspect an existing USB acquisition manifest without alteration")
    p.add_argument("--run-dir", required=True)
    ns = p.parse_args(argv)
    print(json.dumps(inspect(ns.run_dir), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
