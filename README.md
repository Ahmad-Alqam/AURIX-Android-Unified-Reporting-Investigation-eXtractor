# AURIX-Android-Unified-Reporting-Investigation-eXtractor

AURIX inventories selected Android artifacts from an existing extraction
or collects selected files from an authorized, rooted USB-connected phone.
It can run ALEAPP on that evidence and record analysis status and report
locations in the AURIX manifest.

## Run acquisition and analysis

For the simplest workflow, run this from the repository root:

```powershell
python main.py
```

Choose phone collection or an existing extraction from the menu. Phone
collection requires you to confirm authorization; AURIX then uses the
bundled ADB tool, creates a unique case ID, and runs ALEAPP automatically.
For USB collection, connect and authorize the phone before starting. The
first ALEAPP run downloads the verified release and requires internet.

The managed ALEAPP integration downloads the pinned official Windows
portable release the first time `--with-aleapp` is used, verifies its
SHA-256, and caches it under the current user's local application data.
The runtime is not copied into the AURIX repository. First use needs an
internet connection and about 55 MB of download space. ALEAPP is an
independent MIT-licensed project by Alexis Brignoni; see the
[official ALEAPP repository](https://github.com/abrignoni/ALEAPP).

From the repository root, collect from the authorized rooted USB phone and
generate both AURIX and ALEAPP reports:

```powershell
python -m acquisition usb `
  --adb-path .\adb\ADBTOOL\adb.exe `
  --authorized `
  --case-id PHONE01 `
  --with-aleapp
```

By default, case files and reports are written outside the repository to
`C:\AURIX-Cases\<CASE-ID>\run-<unique-id>\`. AURIX creates the directory
automatically. Use `--workspace D:\ProtectedCases` to choose another
protected evidence location.

To analyze an existing Android extraction instead:

```powershell
python -m acquisition import `
  --source C:\evidence\android `
  --case-id CASE01 `
  --with-aleapp
```

With ALEAPP enabled, AURIX passes the existing extraction directly to
ALEAPP and skips its own artifact discovery and file hashing. The AURIX
manifest marks inventory and hashing as not performed; ALEAPP's report is
the artifact analysis. To use AURIX's limited candidate inventory and
baseline hashing instead, omit `--with-aleapp` (or `--aleapp-path`).

Use `--aleapp-path C:\path\to\aleapp.exe` instead of `--with-aleapp` to run
an existing ALEAPP installation. Managed releases are currently provided
for Windows x64 and ARM64. The managed release version and archive SHA-256
are pinned in the AURIX installer and included in each run's manifest.

The USB collector is selective, not a full-device acquisition. ALEAPP can
only parse artifacts present in the collected directory; missing inputs do
not establish that an artifact is absent from the phone. For broader ALEAPP
coverage, analyze a complete filesystem extraction with `import` mode.

Each run stores the ALEAPP report under `aleapp-report` beside the AURIX
manifest. The manifest records the analysis status, exit code, report path,
and log path. Use `python main.py` for the interactive launcher, or
`python -m acquisition` for the full command-line interface.
`python -m acquisition.test_acquisition` remains available for
backward compatibility.

## Project layout

- `acquisition/cli.py` and `acquisition/__main__.py`: command-line pipeline
- `main.py`: interactive one-command launcher
- `acquisition/phone_collector.py`: rooted USB discovery and collection
- `acquisition/dataset_importer.py`: existing extraction inventory
- `acquisition/aleapp_installer.py` and `acquisition/aleapp_runner.py`:
  verified ALEAPP provisioning and report execution
- `acquisition/artifact_discovery.py` and
  `acquisition/acquisition_manifest.py`: classification and run metadata
- `integrity/`: file integrity checks
- `tests/`: offline unit tests