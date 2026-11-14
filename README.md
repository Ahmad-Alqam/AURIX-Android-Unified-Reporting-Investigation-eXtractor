# AURIX — Android Unified Reporting & Investigation eXtractor

**AURIX** is a Python-based Android forensic investigation tool. It collects accessible evidence from an authorized rooted phone or imports an existing Android extraction, processes records with ALEAPP, builds a timeline, analyzes images, correlates artifacts, and generates two forensic reports.

**Status:** Under development. AURIX performs selective collection, not a complete physical image, and is not a certified forensic suite.

## Features

| Component | Status |
| --- | --- |
| Rooted Android USB/ADB acquisition and existing-extraction import | Implemented; collection is selective |
| Candidate SHA-256 baseline and source-integrity checks | Implemented |
| Pinned ALEAPP v2026.4.3 integration | Implemented |
| Normalization to JSONL and SQLite | Implemented |
| Strict raw timeline and source-linked investigation index | Implemented |
| Deterministic correlations, discovery rules and investigation search | Implemented |
| Gemini cloud image analysis and resumable results gallery | Implemented; subject to API permissions and quota |
| Optional Gemini contextual investigation | Implemented; explicit cloud-upload authorization required |
| Automatic Claude-style technical and non-technical reporting v2.1 | Implemented and tested |
| Graphical user interface | Planned; currently command-line only |

## Requirements and installation

- **Windows 10/11** and **Python 3.11+**.
- **Microsoft Edge or Chrome** installed for PDF generation. Neither WeasyPrint nor MSYS2 is required.
- Internet access on first use to retrieve the verified, pinned ALEAPP release. Internet access and API authorization are also required for Gemini.
- For USB acquisition: an **authorized, USB-debugging-enabled rooted Android phone** and the bundled `adb/ADBTOOL/adb.exe`. AURIX checks for UID `0`; it does not root the phone.
- Adequate free disk space for extraction and reports. **FFmpeg is optional** for video-keyframe extraction and is not installed by pip.

All Python packages are in **one** `requirements.txt` (Pillow, python-dotenv, Jinja2 and pillow-heif). From PowerShell in the repository root:

```powershell
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python main.py
```

Gemini features use a local **`.env`** file in the repository root. Set your own API key and authorizations before using cloud analysis:

```dotenv
GEMINI_API_KEY=your_api_key_here
AURIX_CLOUD_ENABLED=true
AURIX_CLOUD_UPLOAD_AUTHORIZED=true
AURIX_FREE_TIER_CONFIRMED=true
```

Never commit or share `.env`. Cloud upload must also be explicitly authorized through the corresponding investigation command where required. An interrupted or quota-limited image analysis can leave partial saved results.

## Processing workflow

```text
Rooted Android phone (USB/ADB) OR existing Android extraction
                          |
              Acquisition / import + SHA-256 baseline
                          |
                  ALEAPP artifact parsing
                          |
             Source-integrity and parser checks
                          |
             Normalization + strict raw timeline
                          |
               Gemini image analysis (resumable)
                          |
             Investigation index + correlations
                          |
              Automatic dual forensic reporting
```

The raw timeline records eligible observations and **does not itself establish criminal activity**. AI image classifications and inferred relationships remain investigative leads requiring source review.

## Launch AURIX

```powershell
python main.py
```

The main menu contains **four options**:

```text
1. Acquire from Android Device
2. Analyze Existing Extraction
3. Open / Resume Existing Case
4. Exit
```

- **1:** Collect accessible data from an authorized rooted USB phone, then process it.
- **2:** Import an existing extraction and run full ALEAPP analysis. Select Android `/data` scope only when applicable.
- **3:** Open a saved `run-*` case for investigation, saved Gemini gallery, resume, or maintenance. **Reporting does not require a menu choice.**

Keep case outputs **outside the Git repository**, for example `D:\Desktop\AURIX_Workspace`.

## Automatic reporting v2.1

After a successful investigation index build, AURIX automatically generates:

- **Technical Forensic Dossier** — findings, exact correlations, timeline/metadata timestamp audit, source references, integrity limitations and up to six locally hash-verified image exhibits.
- **Investigation Case Brief** — plain-language summary, key leads, uncertainty and collection limitations.
- **Annexes** — complete highlights, relationships, finding references (CSV), report JSON and a SHA-256 report manifest.

Reports are saved **inside the same case run** alongside ALEAPP, image, timeline and investigation outputs:

```text
<workspace>/<case-id>/run-<id>/
  manifest.json
  aleapp-report/
  normalized/
  timeline/
  image-auto-gemini/
  investigation/
  reporting/
    report-<timestamp>-<id>/
      AURIX_Technical_Forensic_Dossier.pdf
      AURIX_Investigation_Case_Brief.pdf
      AURIX_Technical_Forensic_Dossier.html
      AURIX_Investigation_Case_Brief.html
      AURIX_All_Highlights.csv
      AURIX_All_Relationships.csv
      AURIX_All_Finding_References.csv
      AURIX_Report_Manifest.json
```

Reporting also regenerates after a successful Gemini resume/reindex or investigation index rebuild. A reporting failure does **not** erase acquired evidence or invalidate a completed investigation index. Existing reports are preserved in separate timestamped folders.

To regenerate and verify reports for an existing case **without rerunning acquisition or ALEAPP**:

```powershell
$run = "D:\Desktop\AURIX_Workspace\CASE-001\run-<run-id>"
$result = python -X utf8 -m reporting generate --run-dir "$run" --format both | ConvertFrom-Json
python -X utf8 -m reporting verify --report-dir "$($result.output_directory)"
```

A verified report manifest confirms the **generated report files** have not changed; it does not guarantee that acquisition or Gemini analysis covered all possible evidence. The report explicitly discloses incomplete collection, unavailable sources, unknown timestamps and AI-coverage limitations. Timestamp extremes (such as 1970 metadata placeholders and future calendar dates) are preserved and audited, not silently removed.

## Validation and limitations

- Latest reported Windows regression run (November 12, 2026): **326 tests, 0 failures/errors, 5 skipped**.
- The Claude-style v2.1 case-report ZIP was generated, visually inspected and its report-file hashes verified; this does not independently rehash the original phone.
- Rooted-phone collection is selective, the hashed candidate inventory is not a full physical image, and ALEAPP may parse only a subset of application artifacts.
- Application messages may not be recoverable even when visible on the phone. Exact identifiers can establish file/record relationships but not intent. Gemini findings are **unverified interpretations**, not proof of possession or wrongdoing.

Keep all case evidence and generated reports private, and use AURIX only with appropriate authorization.
