# AURIX Investigation — Evidence Finder, Correlation, and Gemini Contextual AI

This is the **investigation backend**. It supports local General Discovery and Specific Search, deterministic correlation, **optional Gemini-assisted case interpretation**, and natural-language questions. It works with an already processed AURIX `run-*/` folder. The GUI and unified forensic report generator are separate phases.

## Modules

- `build`: index **all** normalized records plus saved Gemini image findings, create source-linked correlations, and run rules. **Offline only.**
- `search`: investigator-driven exact keywords, apps, dates, media and identifiers; match explanations and source provenance. **Offline.**
- `discover`: bounded, rule-based General Discovery. **Offline.**
- `groups`: technical media duplicates and canonical path observations, not inherently suspicious.
- `ai-preflight`: check shared Gemini `.env` configuration. **No network or upload.**
- `ai-discover`: Gemini **contextual General Discovery**, evaluating up to 5–100 *selected, sanitized* evidence excerpts. It can compare message context and existing verified correlations and propose leads. **Cloud upload only after explicit authorization.**
- `ai-ask`: translate an investigator's natural-language question into local search terms, retrieve matching records, then have Gemini interpret selected evidence with record-linked citations. **Two cloud calls: one for query planning, one for analysis.**
- `ai-results`: list saved contextual analysis JSON files.
- `ai-verify`: recheck each saved AI analysis against indexed record IDs and the source-index summary hash.

**The AI cannot examine the entire case in one request.** Every report explicitly states its indexed candidate count and `exhaustive: false`. AURIX never labels an archive download, image detection, matching URL, or isolated insult as proof of wrongdoing. Unknown app attribution remains unknown.

## Installation

Unzip into the existing AURIX testing repository root, beside `main.py`. It updates `investigation/` and adds `tests/test_investigation_ai.py`. It **does not include an API key**, replace `.env`, change acquisition, or rerun ALEAPP, timeline, or image analysis.

The AI extension reuses **the existing image-analysis implementation and pinned model** from `image_analysis/gemini_cloud.py` and the *same* `.env` at the repository root. No second API key or Gemini SDK is required; install existing project dependencies if missing:

```powershell
python -m pip install -r requirements-gemini.txt
python -m unittest discover -s tests -p "test_investigation*.py" -v

$run = "C:\Users\hamad\Downloads\AURIX-20261107-190601\AURIX-20261107-190601\run-5c45abd27537"
python -m investigation verify --run-dir "$run"
python -m investigation ai-preflight --run-dir "$run"
```

If there is no `investigation.db` for this case, first run:

```powershell
python -m investigation build --run-dir "$run"
```

`build` always remains **fully offline**, and it does not overwrite saved AI interpretation reports.

### Existing `.env` settings

Same as Gemini image analysis:

```dotenv
GEMINI_API_KEY=your_existing_key
AURIX_CLOUD_ENABLED=true
AURIX_CLOUD_UPLOAD_AUTHORIZED=true
AURIX_FREE_TIER_CONFIRMED=true
```

These must already be configured locally. **Do not copy `.env` into a ZIP, commit it, or share it.** Preflight reports only whether the key exists, never its value. The model is pinned to the existing image-analysis model; there is **no paid fallback, no retry loop, and no automatic batch uploading**.

### Contextual General Discovery (AI)

The following commands **send selected case excerpts to Google's Gemini API**. They do not upload original image bytes or the full normalized database. Review data-sharing rules/permissions for the case before consenting. The `--authorize-text-upload` flag must be present on **every** upload command in addition to the `.env` gates.

```powershell
# Broad multi-application sampling (limited, not exhaustive)
python -m investigation ai-discover --run-dir "$run" --max-records 60 --authorize-text-upload

# Focus on the actual Discord evidence rather than ZIP filenames across all apps
python -m investigation ai-discover --run-dir "$run" --app Discord --max-records 60 --authorize-text-upload

# Investigate a specific topic with local retrieval first
python -m investigation ai-discover --run-dir "$run" --query "knife" --max-records 40 --authorize-text-upload
```

### Natural-language investigator questions (AI)

```powershell
python -m investigation ai-ask --run-dir "$run" --app Discord --question "What exactly do the recovered Discord messages say? Are any threats explicit?" --max-records 60 --authorize-text-upload

python -m investigation ai-ask --run-dir "$run" --question "What evidence supports a link between chat attachments, downloads and the corresponding media?" --max-records 60 --authorize-text-upload
```

The first Gemini call proposes search terms, which are checked and used for **local SQLite retrieval**. The second interprets **only the retrieved excerpts**, with evidence aliases resolved back to original AURIX `record_id`s. Unknown citations are removed. Answers explicitly identify limitations and plausible alternative explanations.

### Inspect saved results

```powershell
python -m investigation ai-results --run-dir "$run"
python -m investigation ai-verify --run-dir "$run"
Get-ChildItem "$run\investigation\ai_insights\*.json" | Sort-Object LastWriteTime -Descending | Select-Object -First 3
```

JSON reports contain the AI answer, observations, caveats, evidence IDs, selection count, model name, and index SHA-256. No API key or full model prompt is persisted. Reports are invalidated for verification after rebuilding the investigation index; you can keep the files for audit but should regenerate analyses after rebuilding.

### Original local features remain available

```powershell
python -m investigation search --run-dir "$run" --app Discord --limit 25
python -m investigation search --run-dir "$run" --query "knife" --group-media --limit 20
python -m investigation discover --run-dir "$run" --limit 20
python -m investigation groups --run-dir "$run" --kind sha256 --limit 20
python -m investigation related --run-dir "$run" --record-id "<record_id>"
python -m investigation show --run-dir "$run" --record-id "<record_id>"
```

## Safety, reliability, and limits

- **Cloud consent:** Setting the existing image-analysis `.env` gates alone does not send text. `--authorize-text-upload` is an additional, per-command opt-in. Once used, selected excerpts leave the local device. Minimization/redaction is best-effort and cannot guarantee that all personal data is removed. No full API test was performed in the packaged offline tests.
- **Integrity:** Before upload, verify local index, hash of normalized evidence, and saved Gemini finding hash. An AI result is derived output, not source evidence. Existing normalized, timeline, and Gemini files remain unchanged.
- **No invented evidence citations:** Model aliases must be among locally selected records; unsupported references are discarded. Still, a source-linked interpretation may be wrong, so investigators should inspect original records.
- **Sampling and scope:** General Discovery chooses balanced candidates across communication apps, media, and browser artifacts, not a comprehensive scan of all 138k+ entries. AI Question Answering uses the model's query plan and deterministic local retrieval; it can miss results. Dates with unknown timezone remain uncertain; source identity is never inferred from path alone.
- **Privacy:** Prompts send a bounded selection of text and metadata. URLs have query strings removed, and common credentials/addresses/phones are redacted where recognizable, but redaction is not exhaustive. Use only cases whose disclosure is authorized.
- **Costs/rate limits:** A single `ai-discover` normally makes one request, `ai-ask` normally makes two. If a call fails, the command stops rather than selecting a paid model or retrying indefinitely. Free-tier availability and quota depend on the key/project and cannot be inferred from source code.
- **No false verdicts:** An insult, a test ZIP, weapon-related image label, or shared URL alone does not establish suspicious/criminal behavior. The report differentiates observed evidence, model interpretation, and benign alternatives.


## Investigation Accuracy v2.1 (derived-only corrections)

The original normalized and timeline outputs remain immutable. This version
adds export-aware source attribution, communication event typing, derived
investigator/comprehensive timelines, conservative duplicate grouping, and
Gemini classification-contradiction audit records. It never infers a deletion
operation from a statement such as "I deleted it" or an empty call record.

New commands:

```powershell
python -m investigation timeline-audit --run-dir "$run"
python -m investigation timeline --run-dir "$run" --view investigator --app Threema --limit 30
python -m investigation timeline --run-dir "$run" --view comprehensive --from-utc 2022-11-25 --to-utc 2022-11-26 --limit 30
python -m investigation ai-results --run-dir "$run"
python -m investigation ai-verify --run-dir "$run" --allow-stale
```

`--allow-stale` reports old Gemini insights after an index rebuild as stale;
these are not counted as valid current-case analyses. The original strict
verification remains available without that flag. For full upgrade instructions
and the two case paths, see `ACCURACY_V2_README.md` in the package root.

## Native evidence/timeline improvements (2026-11-16)

The default `timeline` view is now `focus`: it shows all high-signal and
non-browser investigator observations plus **at most two chronologically first
ordinary Chrome/Firefox visits per UTC day**. These visits are a navigation
sample, **not** a representation of all visits or a suspicion score. Full
browser history remains in `--view investigator`, `--view original`, and
`--view comprehensive`, with full-text search unchanged. Supplying `--app Chrome`
or `--app Firefox` to `--view focus` disables browser sampling.

```powershell
python -m investigation timeline --run-dir "$run" --view focus --limit 100
python -m investigation timeline --run-dir "$run" --view investigator --app Chrome --limit 100
python -m investigation timeline-audit --run-dir "$run"
```

General Discovery now includes a **moderate, source-linked exact-URL
communication ↔ browser-visit link** only when the two independently attributed
records are timestamped within 24 hours. Identical URLs in raw API cache
metadata do not qualify. These links do **not** prove a browser action was
caused by a message, user intent, or unlawful behavior.

This changes the derived investigation rules (schema **2.4**). Rebuild the
**existing case investigation index** offline for new rule results; it does not
rerun ADB, ALEAPP, image analysis, or normalization and does not modify their
source files. Back up the previous `investigation/` directory first if saved
Gemini text interpretations need to be retained as historical/stale outputs.

For future authorized *live* acquisitions, `phone_collector.py` retries
SQLite WAL/SHM/journal content mismatches up to three times, preserving failed
status when bytes never verify; this does not retroactively recover the
original two failed Magisk files. Discord cache discovery now filters named
candidate files on the phone **before** its safety cap and records specific
bounded errors when device paths remain inaccessible. Root/SELinux/lockscreen
restrictions cannot be bypassed by offline reindexing.
