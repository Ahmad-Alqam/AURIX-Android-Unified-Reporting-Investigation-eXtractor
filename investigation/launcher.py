"""Simple investigator console integrated into AURIX's existing main menu.

The console is local-only unless an investigator explicitly opts into one
bounded Gemini text request from the AI submenu. No report or GUI is created.
"""
from __future__ import annotations

import json
from pathlib import Path
import sqlite3

from .ai_investigation import analyze, preflight, saved_insights, verify_ai
from .evidence_index import InvestigationError, _safe_root, SCHEMA_VERSION
from .evidence_search import findings, related, search, show, stats
from .pipeline import build, verify
from .timeline_views import timeline_events, timeline_audit
from .quality_audit import quality_audit


def _display(obj: object) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True, default=str))


def _ask_limit(default: int = 20, maximum: int = 100) -> int:
    value = input(f"Maximum results [default {default}, maximum {maximum}]: ").strip()
    if not value:
        return default
    try:
        limit = int(value)
    except ValueError as exc:
        raise InvestigationError("Results limit must be an integer") from exc
    if not 1 <= limit <= maximum:
        raise InvestigationError(f"Results limit must be from 1 to {maximum}")
    return limit


def _ask_run() -> Path | None:
    entered = input("Existing AURIX run-*/ directory path: ").strip().strip('"')
    if not entered:
        print("No case selected.")
        return None
    return _safe_root(Path(entered))


def build_verified_index(run: Path) -> dict:
    """Rebuild only derived outputs; never mutate normalized or Gemini sources."""
    summary = build(run)
    result = verify(run)
    print("Investigation index rebuilt and source-verified (offline).")
    _display({"run_id": summary["run_id"], "normalized_records": result["normalized_records"],
              "gemini_records": result["gemini_records"],
              "investigator_timeline_records": result["investigator_timeline_records"],
              "relationships": summary["relationships"]["relationships"],
              "discovery_findings": summary["discovery"]["findings"]})
    print("Saved AI interpretations from older indexes remain available but become stale.")
    return result


def auto_build_new_case(workspace: Path, case_id: str, before: set[str] | None = None) -> Path | None:
    """Find the newly created run deterministically after acquisition/analysis.

    Never guess the newest directory by modification time. If no unique new
    manifest-backed run exists, leave the source case untouched and explain
    that the user can select the run through the Investigation menu.
    """
    case_dir = Path(workspace) / case_id
    if not case_dir.is_dir() or case_dir.is_symlink():
        return None
    before = before or set()
    candidates = []
    for run in case_dir.glob("run-*"):
        if run.name in before or run.is_symlink() or not run.is_dir():
            continue
        manifest = run / "manifest.json"
        if manifest.is_symlink() or not manifest.is_file():
            continue
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if (data.get("case_id") == case_id and data.get("run_id") == run.name
                and (run / "normalized" / "forensic_records.jsonl").is_file()):
            candidates.append(run)
    if len(candidates) != 1:
        print("Investigation was not auto-built: a unique newly processed run was not found."
              " Use Open / Resume Existing Case (main-menu option 3) with the run-* path.")
        return None
    run = candidates[0]
    try:
        build_verified_index(run)
    except (InvestigationError, sqlite3.DatabaseError, OSError, ValueError) as exc:
        # Acquisition/ALEAPP/normalization succeeded and the original outputs
        # remain usable. Derived investigation failures must not misreport them.
        print(f"Investigation indexing could not complete: {exc}")
        print("Source outputs were preserved. Retry from Advanced Case Maintenance.")
        return None
    return run


def _ai_menu(run: Path) -> None:
    print("1. Gemini preflight (no upload)")
    print("2. Ask Gemini about selected evidence (upload requires explicit consent)")
    print("3. Gemini contextual discovery (upload requires explicit consent)")
    print("4. List saved AI analyses")
    print("5. Verify saved analyses (allow historical stale results)")
    action = input("Choose AI action [4]: ").strip() or "4"
    if action == "1":
        _display(preflight(Path(__file__).resolve().parents[1]))
    elif action in {"2", "3"}:
        app = input("Application filter (optional): ").strip() or None
        question = (input("Investigation question: ").strip() if action == "2" else
                    input("Topic filter (optional): ").strip())
        if action == "2" and not question:
            raise InvestigationError("An investigation question is required")
        count = _ask_limit(50, 100)
        print("Gemini receives selected text excerpts from this forensic case, NOT the entire case.")
        authorized = input("Authorize uploading these selected excerpts to Gemini? Type YES: ").strip()
        if authorized != "YES":
            print("Cloud request cancelled. No upload performed.")
            return
        _display(analyze(run,mode="ask" if action == "2" else "discover",
                         question=question if action == "2" else None,
                         query=question if action == "3" else None,
                         application=app,max_records=count,max_leads=12,
                         authorize_text_upload=True))
    elif action == "4":
        _display(saved_insights(run, 20))
    elif action == "5":
        _display(verify_ai(run, allow_stale=True))
    else:
        print("Invalid AI action.")


def open_investigation(run: Path) -> None:
    run = _safe_root(Path(run))
    print("Investigation case:", run)
    index_file = run / "investigation" / "investigation.db"
    if index_file.is_symlink():
        raise InvestigationError("Refusing a linked investigation database")
    reason = None
    if not index_file.is_file():
        reason = "No investigation index exists"
    else:
        try:
            with sqlite3.connect(index_file.as_uri() + "?mode=ro", uri=True) as con:
                row = con.execute("SELECT value FROM metadata WHERE key='schema_version'").fetchone()
            existing_schema = row[0] if row else "unknown"
            if existing_schema != SCHEMA_VERSION:
                reason = f"The investigation index uses schema {existing_schema}; required {SCHEMA_VERSION}"
            else:
                verify(run)
                print("Existing investigation index and indexed sources verified.")
        except (InvestigationError, sqlite3.DatabaseError, OSError, ValueError) as exc:
            reason = f"Existing investigation index could not be verified ({exc})"
    if reason:
        print(reason)
        if input("Build/rebuild the offline investigation index now? (yes/no): ").strip().lower() != "yes":
            return
        build_verified_index(run)
    while True:
        print("\nAURIX INVESTIGATION")
        print("1. Build / rebuild & verify index (offline)")
        print("2. Case overview + timeline relevance audit")
        print("3. Review / focus / highlights / investigator / original / comprehensive timeline")
        print("4. Specific evidence search")
        print("5. General Discovery leads")
        print("6. Show a source-linked record")
        print("7. Related evidence for a record")
        print("8. Gemini contextual investigation (opt-in upload)")
        print("9. Saved Gemini analyses")
        print("0. Return to previous menu")
        action = input("Investigation option [2]: ").strip() or "2"
        if action == "0":
            break
        try:
            if action == "1":
                build_verified_index(run)
            elif action == "2":
                _display(stats(run))
                _display(timeline_audit(run))
                _display(quality_audit(run))
            elif action == "3":
                view = input("Timeline view [review/focus/highlights/investigator/original/comprehensive] [review]: ").strip().lower() or "review"
                app = input("Application filter (optional): ").strip() or None
                from_utc = input("From UTC (date/ISO; optional): ").strip() or None
                to_utc = input("To UTC exclusive (date/ISO; optional): ").strip() or None
                limit = _ask_limit()
                _display(timeline_events(run,view=view,application=app,
                    from_utc=from_utc,to_utc=to_utc,limit=limit))
            elif action == "4":
                query = input("Keyword or phrase: ").strip()
                app = input("Application filter (optional): ").strip() or None
                if not query and not app:
                    raise InvestigationError("Enter a search phrase or application")
                _display(search(run,query=query or None,application=app,limit=_ask_limit()))
            elif action == "5":
                _display(findings(run,limit=_ask_limit()))
            elif action == "6":
                rid = input("Exact evidence record ID: ").strip()
                if not rid:
                    raise InvestigationError("A record ID is required")
                _display(show(run,rid))
            elif action == "7":
                rid = input("Exact evidence record ID: ").strip()
                if not rid:
                    raise InvestigationError("A record ID is required")
                _display(related(run,rid,_ask_limit()))
            elif action == "8":
                _ai_menu(run)
            elif action == "9":
                _display(saved_insights(run, 20))
            else:
                print("Invalid investigation option.")
        except (InvestigationError, sqlite3.DatabaseError, OSError, ValueError) as exc:
            print(f"Investigation operation failed: {exc}")


def menu() -> None:
    try:
        run = _ask_run()
        if run is not None:
            open_investigation(run)
    except (InvestigationError, sqlite3.DatabaseError, OSError, ValueError) as exc:
        print(f"Cannot open investigation case: {exc}")
