# AURIX — Android Unified Reporting & Investigation eXtractor

**AURIX** is a Python-based Android digital forensics capstone project. It helps investigators collect or import authorized Android data, process artifacts, preserve integrity information, and review a chronological timeline.

AURIX is **under development**. It is not a complete physical-imaging tool or a certified forensic suite.

## Features and progress

| Component | Status |
| --- | --- |
| Import existing Android filesystem extractions | Implemented and tested |
| Selective acquisition from a rooted phone over USB/ADB | Implemented; real-device end-to-end testing pending |
| USB authorization and root access checks | Implemented; collection stops if UID `0` is unavailable |
| Candidate artifact discovery and SHA-256 integrity checks | Implemented and tested |
| ALEAPP v2026.4.3 integration | Implemented and tested on an imported dataset |
| Artifact normalization to JSONL and SQLite | Implemented and tested |
| Strict raw forensic timeline | Implemented and verified |
| Automatic ALEAPP → normalization → timeline workflow | Implemented and tested on an imported dataset |
| Reprocess existing ALEAPP results without rerunning acquisition | Implemented and tested |
| Graphical user interface (GUI) | **Planned** |
| AI image analysis, OCR, and evidence correlation | **Planned** |
| AI-assisted investigative timeline and unified forensic reports | **Planned** |

## Processing workflow

```text
Rooted Android phone (USB/ADB)   OR   Existing Android extraction
                \                       /
                 Acquisition / Import
                         |
              Candidate SHA-256 baseline
                         |
                  ALEAPP v2026.4.3
                         |
             Candidate integrity recheck
                         |
                Artifact normalization
                         |
                 Raw event timeline
                         |
                   Case outputs
```

**Important:** The raw timeline records eligible events in chronological order. It does **not** infer relationships, suspicious activity, or conclusions. Those capabilities belong to the planned analysis phase.

## Requirements

- Windows 10/11 and Python 3.11 or later.
- Enough disk space for case outputs; full ALEAPP analysis has no output-size or time limit by default (a free-space safety check remains enabled).
- Internet access on first use to download the verified, pinned ALEAPP release.
- For USB acquisition: a connected, USB-debugging-enabled **rooted** Android phone, an authorized examiner, and ADB (`adb/ADBTOOL/adb.exe`).

AURIX checks root access through ADB or `su` and requires UID `0` before collection. It **does not root the device** or target emulators. The latest root-status patch also prints the verified result and access method in the console.

ALEAPP is developed separately: [ALEAPP on GitHub](https://github.com/abrignoni/ALEAPP).

## Quick start

Open PowerShell in the repository root:

```powershell
python -m unittest discover -s tests -v
python main.py
```

The launcher provides four options:

```text
1. Collect from a connected Android phone
2. Analyze an existing Android extraction
3. Reprocess an existing AURIX case (no ALEAPP rerun)
4. Exit
```

- **Option 1:** Confirm authorization, select an output directory, and acquire selected artifacts from an authorized rooted USB phone. AURIX refuses collection when device/root validation fails.
- **Option 2:** Select an extracted Android data directory, choose full ALEAPP analysis or limited triage, and select an output directory. Answer **yes** to the `/data` question only when the selected directory itself represents Android's `/data`.
- **Option 3:** Select an existing `run-*` directory to rebuild normalized records and the raw timeline without rerunning ALEAPP. Previous results are preserved.

Keep your case output directory **outside the Git repository** (for example, `D:\Desktop\AURIX_Workspace`).

### Optional command-line examples

Full analysis of an extracted Android `/data` directory:

```powershell
python -m acquisition import `
  --source "D:\Downloads\android_13_data\data" `
  --workspace "D:\Desktop\AURIX_Workspace" `
  --case-id CASE-001 `
  --scope android_data_directory `
  --with-aleapp `
  --aleapp-input-mode full
```

Reprocess and verify an existing case:

```powershell
$run = "D:\Desktop\AURIX_Workspace\CASE-001\run-<run-id>"
python -m acquisition reprocess --run-dir "$run"
python -m timeline verify --input "$run\timeline"
```

The verification command checks the original `timeline/` output. Reprocessed timelines use a separate `timeline-reprocess-*` folder. Replace `<run-id>` with the actual run directory name.

## Case outputs

Each run is stored under `<workspace>/<case-id>/run-<id>/` and can contain:

| Output | Purpose |
| --- | --- |
| `manifest.json` | Candidate acquisition and hash inventory |
| `aleapp-report/` | ALEAPP-generated analysis and exports |
| `normalized/` | Structured forensic records (`.jsonl`) and SQLite index (`.db`) |
| `timeline/` | Eligible chronological events and integrity metadata |
| `postprocessing_status.json` | Automatic normalization/timeline execution status |

Outputs depend on the steps successfully completed. Original imported evidence is not copied in the hash-only baseline mode. Keep forensic case files private and out of GitHub.

## Test results

A full **imported Android 13 dataset** workflow completed with:

- **18,036** candidate files in the SHA-256 baseline; **0** changed or unavailable after analysis.
- **346** ALEAPP TSV exports and **486,648** normalized records; **0** rejected rows.
- **1,345** raw timeline entries; timeline SHA-256 and SQLite verification passed.
- **83** automated tests run on Windows: **82 passed, 1 skipped** (symlink creation unavailable).

These counts are **not** evidence completeness guarantees. Some ALEAPP parsers may fail individually, and candidate hashes do not cover every file read by full-input ALEAPP. Physical rooted-phone end-to-end validation remains pending.

## Development roadmap

1. **Validate USB acquisition:** Test connection, root checks, selective collection, and the entire pipeline on an authorized physical rooted phone.
2. **Expand artifact support:** Improve mappings, provenance, parser diagnostics, and artifact coverage.
3. **Build a GUI:** Add case creation, source/device selection, acquisition progress, artifact browsing, raw timeline filtering, and safe report export. The current interface is command-line only.
4. **Add AI-assisted analysis:** Analyze images (including OCR where appropriate), identify potential evidence, and correlate artifacts with explainable references to source records.
5. **Create investigative views and reports:** Develop an AI-assisted investigative timeline separate from the raw timeline, plus consolidated forensic report generation.
6. **Validate the complete application:** Security, integrity, usability, and end-to-end testing across supported data sources.

## Forensic limitations

Use AURIX only with proper authorization. USB acquisition is **selective**, not a full physical image. A SHA-256 baseline of discovered candidates is not an atomic snapshot or a hash of the entire ALEAPP input. A successful ALEAPP process does not mean every parser succeeded. Normalized records may have unknown classifications or timestamps, and timeline proximity must never be treated as proof of a relationship.

**AURIX's goal:** Provide a traceable, modular workflow from Android acquisition to evidence review while keeping observed facts separate from future AI-assisted interpretation.
