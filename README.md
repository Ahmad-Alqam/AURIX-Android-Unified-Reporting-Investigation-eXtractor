# AURIX — Android Unified Reporting & Investigation eXtractor

**AURIX** is a Python-based Android digital-forensics capstone project for **authorized acquisition, artifact extraction, integrity tracking, normalization, and chronological review**. It supports collecting selected artifacts from a rooted Android device connected by USB or analyzing an existing Android filesystem extraction. It integrates **ALEAPP v2026.4.3** for artifact parsing.

AURIX is a research and development prototype, **not** a certified forensic acquisition suite. It does not create a complete physical image of a phone or guarantee recovery of all evidence.

## Current development status

| Component | Status | Notes |
| --- | --- | --- |
| Physical USB / ADB collection | Implemented; physical-device validation pending | USB-only (`adb -d`), authorized rooted device required; selective collection |
| Imported extraction discovery | Implemented and tested | Candidate inventory and streaming SHA-256 baselines |
| ALEAPP parsing | Implemented and tested on an imported dataset | Managed/pinned ALEAPP **v2026.4.3**; full and limited-triage modes |
| Artifact normalization | Implemented and tested independently | JSONL + SQLite index; partial semantic mapping coverage |
| Raw forensic timeline | Implemented and tested independently | Strict allowlist; **no inferred relationships** |
| Automatic normalization → timeline integration | Implemented in the integration patch; full workflow validation pending | Runs after successful ALEAPP execution and candidate-integrity checks |
| Reprocess an existing case | Implemented in the integration patch | Rebuilds normalization/timeline without rerunning ALEAPP |
| AI image analysis and OCR | Planned | Not included in current prototype |
| Evidence identification and correlation | Planned | Rule-based and AI-assisted analysis not included yet |
| AI-assisted investigative timeline | Planned | Separate from the raw chronological timeline |
| Consolidated AURIX forensic report | Planned | ALEAPP's generated report is available today |

> **Release note:** The automatic postprocessing and reprocessing menu require the updated `main.py` and `acquisition/cli.py` from the **normalization/timeline integration patch**. The case-output directory prompt for **both** USB and import modes requires the newer **output-path-selection** `main.py`. Check those files are installed before treating this table as a description of your local checkout.

## How it works

```text
Authorized USB phone                 Existing Android extraction
        |                                       |
        +-------------------+-------------------+
                            |
                 Acquisition / Import
                            |
                 Candidate Discovery
                            |
                  SHA-256 Baseline
                            |
                     ALEAPP v2026.4.3
                            |
           Post-analysis candidate hash checks
                            |
                Artifact Normalization
                            |
               Raw Forensic Timeline
                            |
                     Case Outputs

Planned later: AI image analysis → evidence correlation →
              investigative timeline → consolidated reporting
```

The raw timeline shows **when eligible source records were recorded**. It does not conclude that nearby events are related or suspicious. Relationship detection belongs to the future correlation engine.

## Requirements

- **Windows 10/11** and a supported **Python 3.10+** installation (the project has also been tested with Python 3.14 on Windows for normalization/timeline).
- Sufficient free space for case outputs; full ALEAPP runs may use **many gigabytes**.
- For USB acquisition: a **personally owned or otherwise authorized**, USB-debugging-enabled, **rooted Android phone**, a data-capable USB cable, and the trusted ADB binary under `adb/ADBTOOL/`.
- For managed ALEAPP: first-use internet access to obtain the pinned release; AURIX verifies the downloaded distribution before using it. Subsequent use relies on a verified local cache.
- No extra `pip` packages are required for the project's normalization and timeline modules; they use the Python standard library. ALEAPP runs as a separate managed tool.

ALEAPP upstream: <https://github.com/abrignoni/ALEAPP>

## Project structure

```text
AURIX-Android-Unified-Reporting-Investigation-eXtractor/
├── main.py                       # Interactive launcher
├── acquisition/
│   ├── cli.py                    # Pipeline orchestration, reprocess command
│   ├── phone_collector.py        # Authorized selective USB collection
│   ├── dataset_importer.py      # Imported dataset inventory
│   ├── artifact_discovery.py     # Candidate classification
│   ├── aleapp_installer.py       # Managed ALEAPP v2026.4.3
│   ├── aleapp_runner.py          # Execution and progress monitoring
│   ├── candidate_view.py        # Limited triage input preparation
│   ├── source_consistency.py     # Post-analysis candidate hash checks
│   └── report_dedup.py           # Optional generated-output dedup review
├── adb/ADBTOOL/                 # Trusted ADB for Windows
├── integrity/                   # SHA-256 integrity functions
├── parsers/                     # ALEAPP TSV reading and normalization
├── timeline/                    # Strict raw forensic timeline
├── tests/                       # Automated tests
└── README.md                    # This single project guide
```

## Quick start (Windows PowerShell)

Open PowerShell **in the repository root**, the folder containing `main.py`.

### 1. Check Python and run tests

```powershell
python --version
python -m unittest discover -s tests -v
```

To run phase-specific tests:

```powershell
python -m unittest discover -s tests -p "test_normalization.py" -v
python -m unittest discover -s tests -p "test_timeline.py" -v
python -m unittest discover -s tests -p "test_pipeline_integration.py" -v
python -m unittest discover -s tests -p "test_usb_phone_target.py" -v
```

The last two test files are available if their corresponding patches have been installed. Inspect failures rather than assuming that a prior successful test result applies to a modified checkout.

### 2. Start the interactive launcher

```powershell
python main.py
```

In the **integrated launcher**, the menu is:

```text
1. Collect from a connected Android phone
2. Analyze an existing Android extraction
3. Reprocess an existing AURIX case (no ALEAPP rerun)
4. Exit
```

**Option 1 — USB:** Confirm collection authorization, connect a physical rooted USB device, and select a **case output directory**. AURIX uses USB-only ADB targeting; it does **not** hardcode an emulator serial. USB acquisition is **selective**, not a complete phone image.

**Option 2 — Existing extraction:** Enter the extraction directory, select **FULL INPUT** (default) or **LIMITED TRIAGE**, identify whether the supplied root represents Android's `/data`, and select the case output directory.

**Option 3 — Reprocess:** Enter an existing `run-*` directory containing `manifest.json` and the completed `aleapp-report/`. AURIX rebuilds normalization and timeline outputs in **new uniquely named directories** without rerunning acquisition or ALEAPP.

**Output destination:** Recent `main.py` versions prompt:

```text
Enter case output directory (e.g. D:\Desktop\AURIX_Workspace):
```

Example choice: `D:\Desktop\AURIX_Workspace`. Keep all case outputs **outside the Git repository**.

### Choosing the Android extraction scope

When asked:

```text
Is the input root the extracted Android /data directory? (yes/no) [no]:
```

Enter **`yes`** only if the directory itself represents Android's `/data`, such as `D:\Downloads\android_13_data\data` containing subfolders like `system/`, `user/`, and `property/` **relative to `/data`**. Enter **`no`** for an extraction's broader filesystem root containing directories such as `data/`, `system/`, and `vendor/`. The choice affects AURIX's discovery rules; it does not itself choose ALEAPP's full-versus-triage mode.

## Command-line usage

Use the CLI for reproducible investigations and advanced settings. From the project root:

```powershell
python -m acquisition --help
```

### Import a dataset and run the integrated pipeline

```powershell
python -m acquisition import `
  --source "D:\Downloads\android_13_data\data" `
  --workspace "D:\Desktop\AURIX_Workspace" `
  --case-id "CASE-001" `
  --scope android_data_directory `
  --with-aleapp `
  --aleapp-input-mode full
```

With the integration patch installed, a successful run proceeds from ALEAPP through normalization and strict raw timeline generation. Use a **new case ID** for each new acquisition/analysis run.

### USB collection from an authorized rooted device

```powershell
python -m acquisition usb `
  --adb-path ".\adb\ADBTOOL\adb.exe" `
  --authorized `
  --workspace "D:\Desktop\AURIX_Workspace" `
  --case-id "CASE-PHONE-001" `
  --with-aleapp
```

Verify the physical phone first:

```powershell
& ".\adb\ADBTOOL\adb.exe" devices -l
& ".\adb\ADBTOOL\adb.exe" -d get-state
& ".\adb\ADBTOOL\adb.exe" -d shell id -u
& ".\adb\ADBTOOL\adb.exe" -d shell su -c "id -u"
```

A device shown as `emulator-5554` is **not a USB phone**. The USB collector's `adb -d` behavior intentionally does not select it. The phone must permit the necessary protected-data collection; root availability and readable artifact paths vary by device. Test on the actual authorized phone before relying on collection success.

### Fast limited triage

```powershell
python -m acquisition import `
  --source "D:\Downloads\android_13_data\data" `
  --workspace "D:\Desktop\AURIX_Workspace" `
  --case-id "CASE-TRIAGE-001" `
  --scope android_data_directory `
  --with-aleapp `
  --aleapp-input-mode candidate-view `
  --aleapp-categories "device_info,call_history,sms,app_usage,installed_apps,chromium,firefox,wifi" `
  --aleapp-input-max-mb 512
```

This constructs a limited, hash-verified working view from selected candidates. It is **not** equivalent to full ALEAPP analysis: omitted parser dependencies and undiscovered artifacts may affect results. **Absence of a finding in triage does not prove absence of evidence.**

### ALEAPP resource controls

The defaults are:

| Option | Default | Meaning |
| --- | --- | --- |
| `--aleapp-input-mode` | `full` | ALEAPP processes the supplied extraction or collected USB subset |
| `--aleapp-max-output-mb` | `0` | No output-size cap |
| `--aleapp-timeout-seconds` | `0` | No runtime timeout |
| `--aleapp-min-free-mb` | `4096` | Stop if free disk space falls below 4 GiB |
| `--aleapp-monitor-seconds` | `10` | Progress/free-space monitoring interval |

**Unlimited output/time does not guarantee completion.** ALEAPP can encounter parser errors, and AURIX can stop on low disk space, cancellation, or operational failures. Generated output is not automatically erased after failure.

### Reprocess an existing completed case

```powershell
$run = "D:\Desktop\AURIX_Workspace\AURIX-20261027-225750\run-2131aa0e59b2"
python -m acquisition reprocess --run-dir "$run"
```

This skips USB, imported-dataset acquisition, baseline hashing, and ALEAPP execution. It requires an existing case with successful ALEAPP analysis. New outputs are named `normalized-reprocess-*` and `timeline-reprocess-*` so previous results remain intact.

## Standalone normalization and timeline commands

These commands remain useful during development or when testing a new mapping against an existing report.

### Normalize an ALEAPP report

```powershell
$run = "D:\Desktop\AURIX_Workspace\AURIX-20261027-225750\run-2131aa0e59b2"
$aleappOutput = Get-ChildItem -LiteralPath "$run\aleapp-report" -Directory |
  Where-Object { $_.Name -like "ALEAPP_Output_*" } |
  Select-Object -First 1 -ExpandProperty FullName

python -m parsers normalize `
  --aleapp-output "$aleappOutput" `
  --manifest "$run\manifest.json" `
  --output "$run\normalized-test"
```

The output folder must **not** already exist; use a new name for another experiment.

Normalization writes:

- `forensic_records.jsonl` — source-linked, standardized records, including preserved original fields.
- `forensic_records.db` — compact SQLite **index** into the JSONL (keep these two files together).
- `normalization_summary.json` — exported/normalized/rejected counts and mapping coverage.
- `normalization_errors.jsonl` — malformed-row diagnostics.
- `provenance_manifest.json` — source-export and manifest hashes.

Not all exports have specialized semantics. Unrecognized exports are retained as `category: other` with generic mapping; retention is not the same as complete classification. A missing or ambiguous timestamp is **not** assigned a fabricated UTC time.

### Build and inspect a raw forensic timeline

```powershell
python -m timeline build `
  --input "$run\normalized-test" `
  --output "$run\timeline-test"

python -m timeline verify --input "$run\timeline-test"
python -m timeline query --input "$run\timeline-test" --limit 15
python -m timeline query --input "$run\timeline-test" --category sms --limit 15
```

The raw timeline includes only narrowly **allowlisted event/export/timestamp combinations** with supported UTC timestamp semantics. Generic observations, uncertain timestamps, and unsupported event types remain in the normalized dataset rather than being forced into the timeline. It **does not** deduplicate messages, infer links, score suspiciousness, or generate investigative stories.

## Case outputs

A case run typically follows this structure:

```text
<workspace>/
└── <case-id>/
    └── run-<id>/
        ├── manifest.json
        ├── aleapp_progress.json
        ├── aleapp-report/
        │   ├── aleapp.log
        │   └── ALEAPP_Output_.../
        │       ├── _TSV Exports/
        │       ├── _HTML/
        │       └── ...
        ├── normalized/
        │   ├── forensic_records.jsonl
        │   ├── forensic_records.db
        │   ├── normalization_summary.json
        │   ├── normalization_errors.jsonl
        │   └── provenance_manifest.json
        ├── timeline/
        │   ├── timeline_events.jsonl
        │   ├── timeline.db
        │   ├── timeline_summary.json
        │   ├── excluded_records_summary.json
        │   ├── timeline_validation.json
        │   └── timeline_provenance.json
        └── postprocessing_status.json
```

The exact set of files depends on the mode and which steps complete. For reprocessing, look for new `*-reprocess-*` folders and `postprocessing_status-reprocess-*.json` instead of overwriting existing outputs. The pipeline stores postprocessing status separately to avoid modifying `manifest.json` after its SHA-256 has been recorded in normalization provenance.

**Privacy/security:** These folders can contain private messages, browsing history, contacts, location data, images, application databases, or secrets. Store them on appropriately protected storage and **never commit case outputs to GitHub**. If sharing diagnostic output, redact sensitive values first.

## Verified development results (sample dataset, not a completeness guarantee)

An imported **Digital Corpora Android 13** `/data` extraction was used for functional testing:

| Stage | Observed result |
| --- | --- |
| Candidate discovery / baseline | 18,036 selected candidate files; post-analysis hashes matched |
| Full ALEAPP v2026.4.3 | Completed in about 32 minutes; approximately 11 GiB generated |
| ALEAPP exports | 346 TSV files containing 486,648 exported rows |
| Normalization (standalone) | 486,648 rows preserved; 0 rejected; 16 normalization tests passed |
| Raw timeline (standalone) | 1,345 conservative timeline entries; 17 timeline tests passed; SQLite/SHA-256 verification passed |

These counts **do not** represent 486,648 unique forensic events or 1,345 distinct real-world activities. Multiple ALEAPP exports may describe overlapping records. Approximately 437,857 normalized rows in this run used generic mappings. The strict raw timeline intentionally excludes many observations until their event and timestamp semantics are validated.

Automated integration tests and small end-to-end fixtures passed in development, but a full new **USB → ALEAPP → normalization → timeline** run on the teammate's rooted phone has **not** yet been validated. Source-level ALEAPP parser failures can exist even when ALEAPP's overall process finishes; check logs and affected reports.

## Evidence handling and known limitations

1. **Authorization is mandatory.** Collect only from devices and datasets you are permitted to examine.
2. **Selective USB collection is not physical imaging.** AURIX does not acquire every byte of a device, bypass encryption, or guarantee deleted-artifact recovery.
3. **Discovery hashes are scoped.** AURIX baselines selected candidate files; full ALEAPP can read additional files outside that hashed candidate inventory. These checks do not establish comprehensive parser-input integrity or source authenticity.
4. **Live filesystems can change.** Hash checks and copied files are not an atomic snapshot. Device-side permissions, symlinks, WAL files, and changing SQLite databases can affect consistency.
5. **ALEAPP parser-level failures require review.** A completed ALEAPP process is not proof every plugin ran successfully. Review `aleapp.log` and parser reports before making claims about missing evidence.
6. **Normalization preserves unknowns.** Generic mappings and timestamp uncertainty are explicit. Source artifact hints may be unverified; do not present a hinted source path as independently authenticated.
7. **Chronological proximity is not correlation.** Raw timeline records are independent source observations; no causal or suspicious relationship is inferred simply from their order.
8. **No automatic source deletion.** Keep the original dataset immutable, protect generated outputs, and preserve audit trails. Optional `dedup-report` applies only to stopped **generated ALEAPP output** and must be reviewed before `--apply`.
9. **AI and unified reporting are not yet implemented.** The current system generates ALEAPP reports, normalized records, and a strict raw timeline—not a final AURIX investigative report.

## Roadmap

- Expand specialized artifact mappings, verified source provenance, and parser-level error reporting.
- Validate selective USB acquisition and end-to-end automation on an authorized rooted physical device.
- Add AI-assisted image analysis/OCR with evidence references and confidence/limitations.
- Implement explainable evidence identification and rule-based/AI-assisted correlation.
- Create an **investigative timeline** of evidence-backed hypotheses, kept distinct from the raw timeline.
- Generate a consolidated AURIX forensic report, followed by full end-to-end regression and forensic accuracy testing.

## GitHub and repository hygiene

Keep **one root `README.md`** as the authoritative project guide. After confirming that the information above is sufficient, the older phase-specific documents can be removed from version control, for example:

```text
ALEAPP_V2026_4_3_USB_README.md
LAUNCHER_FIX.md
NORMALIZATION_QUICK_START.md
PATCH_NOTES.md
TIMELINE_QUICK_START.md
WINDOWS_QUICK_START.md
```

Removing these documentation files is optional and **does not affect the Python modules**. If your local checkout contains other guides, review them before deletion. Verify that `.gitignore` excludes case/workspace data, generated reports, credentials, local virtual environments, and any evidence files before committing or pushing. A README must not include raw forensic content or personal identifiers from the test dataset.

## Project purpose

AURIX aims to provide a modular, reproducible Android forensic investigation workflow that separates **acquisition**, **parsing**, **normalization**, **chronological evidence review**, and future **interpretation/correlation**. Results should remain traceable to their sources, and uncertainty should be visible to investigators rather than hidden by automation.
