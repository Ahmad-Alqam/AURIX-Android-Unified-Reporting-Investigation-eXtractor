# AURIX — Android Unified Reporting & Investigation eXtractor

> **Development status — current progress snapshot (November 2026).** This README documents the features implemented and tested **so far**. It is **not** the complete project specification, final feature list, or final capstone documentation. Planned functionality, coverage, and setup details may change as development continues.

**AURIX** is an academic Android digital-forensics project that brings evidence collection, artifact parsing, timeline construction, and AI-assisted image analysis into one workflow. It is designed to help investigators organize **authorized** Android evidence while preserving traceability to the original files.

## Project Overview

AURIX accepts evidence from either a **connected rooted Android phone** (via USB/ADB) or an **existing Android extraction**. It uses **ALEAPP** to parse supported Android artifacts, standardizes the results, and builds a searchable, chronological record of relevant activity. A separate Gemini-powered stage analyzes eligible images and can be resumed without rerunning ALEAPP.

**Processing flow:**

`Phone / Android extraction → Evidence inventory & SHA-256 → ALEAPP → Normalization → Timeline → Media recovery & Gemini analysis`

## Features Implemented So Far

- **Android acquisition:** Collect selected accessible files from an authorized rooted phone, or analyze an imported extraction.
- **Evidence integrity:** SHA-256 hashing, source manifests, provenance records, and checks for unexpected evidence changes.
- **Artifact parsing:** Full ALEAPP processing of supported app, browser, communication, and system artifacts.
- **Normalization:** Convert ALEAPP exports into consistent JSONL and SQLite forensic records, with source references and timestamp-quality checks.
- **Forensic timeline:** Organize timestamped activity, classify system events, and avoid duplicate logical events while retaining source records.
- **Media processing:** Discover images in accessible files, application caches, thumbnails, and supported embedded media sources.
- **AI image analysis:** Gemini-based findings with saved progress and a results gallery; resume interrupted analysis independently.

## Project Structure

| Folder | Responsibility |
|---|---|
| `adb/` and `acquisition/` | Device connection, collection, imports, and ALEAPP execution |
| `integrity/` | Evidence hashing and verification |
| `parsers/` | Artifact normalization and source mapping |
| `timeline/` | Event selection, deduplication, and timeline generation |
| `image_analysis/` | Media recovery and Gemini analysis |
| `tests/` | Automated regression and integration tests |

## Requirements and Setup

- **Windows with Python 3.14** (the tested development environment).
- **USB debugging, ADB, and authorized root access** for physical-phone collection.
- **Internet access** for the managed ALEAPP download and Gemini image analysis.
- A **Gemini API key** and approved cloud-upload configuration for the standard full workflow.

Install dependencies from the repository root:

```powershell
python -m pip install -r requirements-gemini.txt
python -m pip install -r requirements-deep-media-optional.txt
```

### Required `.env` configuration

Create a **`.env` file in the repository root** before starting the normal full acquisition/analysis workflow:

```dotenv
GEMINI_API_KEY=your_api_key_here
AURIX_CLOUD_ENABLED=true
AURIX_CLOUD_UPLOAD_AUTHORIZED=true
AURIX_FREE_TIER_CONFIRMED=true
```

The full workflow performs a **Gemini configuration preflight before ALEAPP starts**. If these settings or the API key are missing, processing stops early. Set the authorization flags to `true` only if you have permission to upload the evidence and have verified your account's free-tier eligibility. Each teammate should use their **own local `.env`**, which must never be committed to GitHub.

## Running AURIX

```powershell
python main.py
```

```text
1. Collect from a connected Android phone
2. Analyze an existing Android extraction (FULL ALEAPP)
3. View / resume Gemini image analysis (NO ALEAPP rerun)
4. Exit
```

For options **1** and **2**, provide the requested source information and **enter the case output directory manually** (for example, `D:\Desktop\AURIX_Workspace`). There is no default workspace path in the interactive menu.

For option **3**, enter the existing `run-*` directory to view saved results or resume Gemini analysis without repeating acquisition, ALEAPP, normalization, or timeline processing.

## Case Outputs

Each case uses a separate directory:

```text
<workspace>/
└── <case-id>/
    └── run-<id>/
        ├── manifest.json
        ├── aleapp-report/
        ├── normalized/
        ├── timeline/
        ├── deep-app-media/
        └── image-auto-gemini/
```

Additional status files and media inventories are saved when the corresponding stages run. Outputs include forensic records, database indexes, timelines, provenance information, and image-analysis findings.

## Current Validation and Limitations

Run the automated suite with:

```powershell
python -m unittest discover -s tests -v
```

**Latest locally reported result:** 175 tests run, **4 skipped**, with no failures. The physical-phone validation run produced **138,265 normalized records** and **93,362 timeline entries**; these figures describe that test case, not a guaranteed result for other devices.

AURIX is an **academic prototype**, not a complete physical-disk imaging or deleted-data recovery solution. Available artifacts depend on device permissions, encryption, the collected data, and ALEAPP parser support. Image-model findings are automated investigative indicators, **not conclusive evidence**.

**Security:** Use AURIX only on devices or datasets you are authorized to examine. Never commit `.env`, API keys, collected evidence, or generated forensic reports to the repository.
