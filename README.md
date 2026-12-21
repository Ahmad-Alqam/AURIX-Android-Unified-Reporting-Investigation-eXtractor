# AURIX — Android Unified Reporting & Investigation eXtractor

**AURIX** is a Python-based Android forensic acquisition, examination, and reporting project. It can collect an accessible subset of data from an **authorized rooted Android device** over USB/ADB or examine an **existing Android extraction**. Both workflows use the same downstream analysis, investigation, and reporting components.

AURIX is a research/capstone tool under development. It is **not a certified forensic suite**, does **not** perform a complete physical image of a phone, and does not guarantee recovery of every application artifact or deleted file. All findings require investigator review.

## Contents

- [Capabilities](#capabilities)
- [System requirements](#system-requirements)
- [Installation](#installation)
- [Run with the graphical interface](#run-with-the-graphical-interface)
- [Run with the command line](#run-with-the-command-line)
- [Processing architecture](#processing-architecture)
- [Case output structure](#case-output-structure)
- [Investigation and reporting commands](#investigation-and-reporting-commands)
- [Collected-image and evidence links](#collected-image-and-evidence-links)
- [Verification and testing](#verification-and-testing)
- [Limitations and security](#limitations-and-security)
- [Troubleshooting](#troubleshooting)

## Capabilities

| Area | Current implementation |
| --- | --- |
| Device acquisition | Authorized, rooted USB/ADB **selective** collection; SHA-256 records and explicit partial-collection warnings |
| Existing-extraction analysis | Inventories an existing directory and runs the same downstream processing; original extraction is not copied wholesale |
| ALEAPP | Managed, verified **ALEAPP v2026.4.3** release, or an explicitly supplied ALEAPP executable |
| Normalization | Converts supported parser outputs into searchable forensic records with source references |
| Timeline | Builds an event timeline, retaining timestamp provenance and uncertainty |
| Image handling | Discovers eligible original images, extracts some derived application media, and provides resumable Gemini image analysis |
| Investigation | Offline SQLite evidence index, source-linked search, exact-identifier correlations, discovery findings, timeline views, and quality checks |
| Contextual AI | Optional, explicitly authorized Gemini analysis of selected investigation excerpts |
| Reporting | **Investigation Case Brief** and **Technical Forensic Dossier**, generated from the shared investigation index |
| Evidence navigation | Local collected-image HTML inventory plus CSV annexes for findings, relationships, and timeline highlights |
| Interfaces | Windows-oriented **PySide6 GUI** and command-line interfaces |

The current source includes **investigation index schema 2.6** and a **report-data schema version 2.2**. These are internal schema identifiers, not statements that the newer professional templates or media navigation are absent.

## System requirements

- **Windows 10/11** (primary target) and **Python 3.11 or later**.
- Python's `pip` and enough free storage for collection, ALEAPP processing, databases, and reports.
- **Microsoft Edge or Google Chrome** (or another supported local Chromium-based browser) to produce PDFs. The browser is used locally; reporting does not require cloud services.
- For the desktop GUI, **PySide6 Essentials** (included in the updated `requirements.txt`).
- For physical-phone collection: a rooted Android device, USB debugging enabled, a trusted USB connection, authorization to examine the device, and working ADB. A Windows `adb.exe` and supporting DLLs are bundled in `adb/ADBTOOL/`.
- For first-time managed ALEAPP setup: internet access to retrieve the pinned release. Subsequent use can reuse the verified cached release.
- For Gemini features: a valid key, configured cloud permissions, internet connectivity, and available API quota.
- **FFmpeg is optional** for video keyframe processing; it is not installed by pip.

## Installation

From PowerShell, in the folder containing `main.py`:

```powershell
python --version
python -m pip install -r requirements.txt --timeout 300 --retries 10
```

The dependency file installs the image-processing, configuration, report-template, and desktop GUI packages. No separate PySide6 installation is needed. The GUI uses Qt Core, Gui, and Widgets, so the smaller `PySide6-Essentials` distribution is sufficient; unused Qt add-ons are not required.

Verify the GUI dependencies:

```powershell
python -c "from PySide6.QtWidgets import QApplication; import shiboken6; print('GUI dependencies available')"
python -m pip check
```

Use the same Python interpreter for installation and running AURIX. An isolated Python virtual environment is recommended if other projects require different dependency versions. ALEAPP, the PDF browser, and optional FFmpeg are external tools, not pip packages.

### Local Gemini configuration

For the integrated **full processing** workflows, the current acquisition CLI performs Gemini authorization preflight when ALEAPP is enabled; the GUI also requires a local `.env` file for these workflows. Create `.env` in the repository root with your **own** credentials and explicit permissions:

```dotenv
GEMINI_API_KEY=YOUR_OWN_KEY
AURIX_CLOUD_ENABLED=true
AURIX_CLOUD_UPLOAD_AUTHORIZED=true
AURIX_FREE_TIER_CONFIRMED=true
```

These flags authorize cloud access; use them **only after confirming that you are allowed to send the selected evidence** to the provider. The source currently pins the Gemini image-analysis model to `gemini-3.5-flash-lite` without a paid-model fallback. API access, availability, and quotas are controlled externally and can interrupt image analysis. Previously saved results are intended to remain available for resumption.

**Never commit `.env`, API credentials, extracted device data, or case reports to Git.** Offline investigation indexing and report regeneration are separate commands and do not upload evidence.

## Run with the graphical interface

Start the desktop application from the repository root:

```powershell
python aurix_gui_final.py
```

1. In the top bar, select the **AURIX project folder** containing `acquisition/cli.py`.
2. Turn **Demo mode OFF** for real acquisition or analysis. Demo mode uses simulated data and does not execute the forensic pipeline.
3. Choose one of the two main workflows:
   - **Collect from phone** — connect an authorized, rooted USB-debugging-enabled Android device, confirm authorization, and select a case output folder.
   - **Analyze an extraction** — select an existing Android extraction directory and a case output folder; mark the Android `/data` option only when the selected folder is that directory.
4. Choose the file-size and collection-budget settings as appropriate. **“No limit” uses a very high internal size limit (100,000,000 MB); it does not imply complete physical-device coverage.**
5. Click **Start**, monitor the progress messages, and preserve any acquisition, ALEAPP, or Gemini warnings.
6. When successful, open **Case results → Reports and checks** to access generated reports, inspect exported files, and run verification checks.

The GUI also has actions for resuming analysis of previously collected USB data, rebuilding derived records, viewing/resuming Gemini results, and working with saved cases.

**Both the phone and extraction workflows launch the same downstream `investigation` build and `reporting generate --format both` steps** after successful processing. If a prerequisite stage fails, inspect the progress log; reports are not guaranteed to exist until reporting finishes successfully.

### Verify the device connection

On Windows, before starting a phone collection:

```powershell
.\adb\ADBTOOL\adb.exe devices
```

Accept the device's USB-debugging prompt. The device should appear as `device` rather than `unauthorized`. AURIX checks root availability; **it does not root the phone**.

## Run with the command line

For the guided text interface:

```powershell
python main.py
```

The main menu provides:

1. **Acquire from Android Device** — authorized rooted USB collection and processing.
2. **Analyze Existing Extraction** — full ALEAPP processing of a supplied extraction.
3. **Open / Resume Existing Case** — investigation, saved image gallery, Gemini resume, and maintenance.
4. **Exit**.

The guided `main.py` workflow automatically invokes the native investigation index and final report generation when the preceding stages succeed. Unlike `main.py`, running **`python -m acquisition.cli` directly** performs the acquisition/processing command only; invoke investigation and reporting separately afterward when using that advanced route.

### Advanced phase commands

The exact case run directory is a folder named `run-*` containing `manifest.json`:

```powershell
$run = "D:\AURIX_Workspace\AURIX-YYYYMMDD-HHMMSS\run-EXAMPLE"

# Offline investigation build and verification
python -m investigation build --run-dir "$run"
python -m investigation verify --run-dir "$run"
python -m investigation stats --run-dir "$run"

# Generate and verify the current pair of reports
$result = python -X utf8 -m reporting generate --run-dir "$run" --format both | ConvertFrom-Json
python -X utf8 -m reporting verify --report-dir "$($result.output_directory)"
```

Substitute the actual existing `run-*` path. There is no need to reacquire the phone or rerun ALEAPP merely to regenerate the two reports.

To search the investigation index:

```powershell
python -m investigation search --run-dir "$run" --query "example"
python -m investigation discover --run-dir "$run" --limit 30
python -m investigation timeline --run-dir "$run" --view review --limit 50
python -m investigation quality-audit --run-dir "$run"
```

For an authorized, **optional** Gemini text query, run `python -m investigation ai-preflight --run-dir "$run"` first. Cloud text analysis requires explicit per-command `--authorize-text-upload`; indexing, local discovery, searching, and report generation do not perform these requests.

## Processing architecture

```text
             Authorized rooted device           Existing extraction
                   (USB / ADB)                    (local folder)
                          \                          /
                           \                        /
                        Acquisition / import inventory
                        + source integrity metadata
                                      |
                         ALEAPP artifact processing
                                      |
                      Normalization + forensic timeline
                                      |
                  Optional/resumable Gemini image analysis
                                      |
                  Native source-linked investigation index
                  + searches + exact correlations + findings
                                      |
                          Shared reporting engine
                                      |
               +----------------------+---------------------+
               |                      |                     |
      Investigation Case Brief   Technical Forensic   Supporting inventory,
              (PDF)              Dossier (PDF)        HTML and CSV files
```

- The source inventory's hashes establish checks for **candidate/acquired files**, not comprehensive integrity coverage of every file ALEAPP may read.
- A partial rooted-USB capture can be processed from its **verified collected subset**, with the missing/unavailable items documented. Strict USB inventory mode is also available through the CLI.
- Imported extraction analysis relies on its original source directory; keep it intact and available.
- AI classifications are **unverified interpretations**, and exact file/URL matches are **relationships**, not proof of intent, common authorship, or criminal activity.
- Normalization and timeline rebuilding are explicit operations on derived outputs; the original source acquisition is not meant to be modified.

## Case output structure

Use a workspace **outside the source repository**, such as `D:\AURIX_Workspace`:

```text
D:\AURIX_Workspace\
  AURIX-<case-id>\
    run-<run-id>\
      manifest.json
      collected/                        # Rooted-USB runs only
      aleapp-report/
      normalized/
      timeline/
      deep-app-media/                   # When derived media exists
      image-auto-gemini/               # When image stage runs
        gallery/
      investigation/
        investigation.db
        findings.jsonl
        correlations.jsonl
      reporting/
        report-<UTC timestamp>-<id>/
          AURIX_Investigation_Case_Brief.pdf
          AURIX_Technical_Forensic_Dossier.pdf
          AURIX_Investigation_Case_Brief.html
          AURIX_Technical_Forensic_Dossier.html
          AURIX_Collected_Images.html
          AURIX_All_Highlights.csv
          AURIX_All_Relationships.csv
          AURIX_All_Finding_References.csv
          AURIX_Report_Data.json
          AURIX_Report_Manifest.json
```

Some directories are conditional on processing options, source type, and successful completion. Each report-generation attempt publishes to a new timestamped folder rather than overwriting previous reports. The **two PDFs** are the primary investigator deliverables; the remaining files are supporting audit and navigation artifacts.

## Investigation and reporting commands

### Final reports

The **Investigation Case Brief** prioritizes evidence-backed messages, an ordered possible account of events, source-linked communications/media records, and explicit evidentiary limitations. It is designed for non-specialist review without unsupported accusations.

The **Technical Forensic Dossier** documents examination scope, collection and parsing caveats, source provenance, exact correlations, selected timelines, media findings, integrity checks, and links to complete supporting exports.

The report renderer uses locally installed Edge/Chrome, with embedded report assets and no remote resources. Report generation itself performs **no cloud requests**. If local PDF rendering is unavailable, HTML-only output can be requested:

```powershell
python -m reporting generate --run-dir "$run" --format html
```

HTML-only generation creates **no PDFs**. The current template can still contain a link to the technical PDF, which will not open when that PDF has not been generated.

### Verification

```powershell
python -m investigation verify --run-dir "$run"
python -m investigation quality-audit --run-dir "$run"
python -m reporting verify --report-dir "D:\AURIX_Workspace\...\reporting\report-..."
```

`reporting verify` checks the generated report package against its manifest. **It does not independently prove that the device was fully acquired, that all source artifacts were recovered, or that an AI interpretation is accurate.** Review the acquisition manifest and the investigation verification results alongside the report package.

## Collected-image and evidence links

`AURIX_Collected_Images.html` is a **local HTML inventory**, not a third forensic report. It separates original acquisition images from locally derived application images and does **not** limit its inventory to images that Gemini successfully processed.

- For **rooted-USB collections**, eligible original images get local links only when their collected files pass the implemented SHA-256 and size verification checks.
- For **imported extractions**, **original-image entries are currently inventory-only and do not get clickable verified-original links** from the reporting generator. The reporting engine does not receive the original import root for this feature. This limitation does **not** prevent the updated PDFs from being generated for imports.
- Eligible **derived images** may be linked separately if their saved files and index metadata verify.
- The gallery covers recognized image-file candidates (`.jpg`, `.jpeg`, `.png`, `.webp`, `.heic`, `.gif`, `.bmp`) and indexed derived images. It is **not** an exhaustive enumeration of all possible images or file formats. Large files and inaccessible files can be listed without a verified link.
- PDF links can open the image inventory and the supporting CSV annexes, but local PDF-reader security settings may block them.
- **Links are local, not standalone evidence attachments.** If a report is moved, its source files are missing, or only the two PDFs are shared, links may not work. Keep the run folder and original evidence accessible to authorized investigators.

The project also generates a separate **Gemini results gallery** under `image-auto-gemini/gallery/`; that page concerns saved AI analyses and is not the same as the collected-image inventory.

## Verification and testing

Run the repository test suite from the project root:

```powershell
python -m unittest discover -s tests -q
```

The tests cover acquisition, import, ALEAPP integration, normalization, timelines, investigation, reporting, evidence references, gallery safety, and regression behavior. **Skipped tests and mocked components do not constitute successful end-to-end validation on every Android device.**

Run the tests with the same interpreter used to run AURIX. Passing automated tests does not replace validating actual acquisition and reporting on an authorized device or extraction.

## Limitations and security

- **Selective acquisition:** USB collection is not a bit-for-bit physical image, and root access does not guarantee access to every volatile, deleted, encrypted, or app-private artifact.
- **Incomplete or volatile sources:** Files can be unavailable, modified during collection, or rejected by integrity/budget checks. Such gaps must remain visible in the manifest and reports.
- **Imported evidence:** Imported originals are not automatically copied into the case; retain the original extraction. Image navigation has the specific limitation described above.
- **Gemini:** Cloud uploads require explicit authorization and an API key. Quota errors or interruptions may result in partial analysis; outputs are not validated ground truth.
- **Interpretation:** Timeline ordering and exact identifier matches do not establish authorship, wrongdoing, or a coherent criminal plan. All conclusions require human verification against source artifacts.
- **Privacy:** Case folders, image inventories, generated reports, and source exports may contain sensitive personal data. Limit access and avoid putting these files or `.env` into a public Git repository.
- **Portability:** Browser-generated PDF annotations and local image links may behave differently across PDF readers, computers, and drives.
- **Platform:** The GUI and included ADB executable target Windows. Other operating systems may need compatible ADB/browser installations and have not been validated here as equivalent.

Use AURIX only on devices and datasets you are authorized to examine.

## Troubleshooting

| Problem | Check / action |
| --- | --- |
| `ModuleNotFoundError: No module named 'PySide6'` | `python -m pip install -r requirements.txt` using the same Python interpreter used to start the GUI. |
| Pip certificate verification error on Windows | On an approved network, try `python -m pip install --use-feature=truststore -r requirements.txt --timeout 300 --retries 10`; ensure the network's root CA is trusted. Do not disable TLS certificate checking. |
| Pip read timeout while downloading dependencies | Retry with `--timeout 300 --retries 10` and a stable connection. |
| GUI only shows sample data | Switch **Demo mode OFF** and select the correct project folder. |
| ADB device is `unauthorized` | Unlock the phone and approve the USB-debugging prompt; rerun `adb devices`. |
| Root not available | AURIX does not grant root. Use an authorized rooted device or analyze an existing extraction instead. |
| GUI says `.env file missing` | Create a local `.env` with your own key and applicable explicit cloud settings before a full ALEAPP-enabled workflow. |
| Gemini returns 429/503 or a partial result | Review quota/service status and preserve/resume the saved analysis; do not claim all images were analyzed. |
| `No investigation.db found` | Finish or rebuild the verified native investigation index before generating reports. |
| PDF browser not found | Install Edge/Chrome, set `AURIX_BROWSER_PATH` to the approved local browser binary if necessary, or use `--format html`. |
| Python reporting command raises `IndexError: list index out of range` | In PowerShell, define `$run` to the actual existing `run-*` directory before passing `"$run"`. |
| Image-gallery links do not open | Check the original case/evidence files, acquisition type, hash-verification status, and local PDF-reader restrictions. Imported originals are currently inventory-only. |
| Report package verifies but investigation is incomplete | Verification checks report-file integrity, **not** full forensic coverage. Review `manifest.json` and investigation verification. |

For additional investigation design notes, see [`investigation/README.md`](investigation/README.md). Use the root dependency file for installation; the older investigation guide references a separate dependency file that is no longer present.
