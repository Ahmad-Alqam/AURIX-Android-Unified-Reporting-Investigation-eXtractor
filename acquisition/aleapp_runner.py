"""Supervised ALEAPP execution with progress, free-space checks and cancellation.

AURIX does not impose an output-size or execution-time cap by default.
Optional limits may be requested explicitly. A low-disk-space threshold remains
a separate safety control. No original evidence is modified by this runner.
"""

import json
import os
import shutil
import signal
import stat
import subprocess
import sys
import time
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path


class AleappError(Exception):
    """Invalid ALEAPP configuration or analysis input."""


@dataclass(frozen=True)
class AleappResult:
    status: str
    exit_code: int | None
    report_directory: str
    log_file: str
    tool_version: str | None = None
    distribution_sha256: str | None = None
    reason: str | None = None
    output_bytes: int = 0
    output_files: int = 0
    elapsed_seconds: float = 0.0
    profile_sha256: str | None = None
    parser_input_integrity_scope: str = "candidate_baselines_only_not_all_aleapp_inputs"
    configured_output_limit_mb: int | None = None
    configured_timeout_seconds: int | None = None
    min_free_space_mb: int = 4096

    def as_manifest_record(self, run_directory: Path) -> dict:
        """Return analysis metadata using paths relative to the case run."""
        base = Path(run_directory).resolve()
        return {
            **asdict(self),
            "report_directory": Path(self.report_directory).relative_to(base).as_posix(),
            "log_file": Path(self.log_file).relative_to(base).as_posix(),
            "input_type": "fs",
            # Discovery rules cover candidate files, not every ALEAPP source.
            "parser_input_integrity_scope": self.parser_input_integrity_scope,
        }


def _write_json_atomic(path: Path, payload: dict) -> None:
    """Replace small status/manifest JSON atomically, never append a partial file."""
    temp = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temp.open("x", encoding="utf-8") as output:
            json.dump(payload, output, ensure_ascii=False, indent=2)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def _scan_output(
    root: Path,
    limit_bytes: int | None = None,
    *,
    full_count: bool = False,
    allow_transient_missing: bool = False,
) -> tuple[int, int]:
    """Count output files, rejecting links/reparse points and special objects.

    ALEAPP can remove temporary files/directories while the monitor is
    enumerating them. Only a FileNotFoundError for an *already enumerated*
    descendant is tolerable during a running-process snapshot. Other errors
    (including permission errors), unsafe objects, and a missing output root
    remain fatal. The post-process final scan is strict.

    This is periodic observation, not an atomic snapshot or filesystem quota.
    A configured size limit may be exceeded between measurements. AURIX does
    not erase generated files. None disables the output-size cap.
    """
    root = Path(root)
    total = 0
    count = 0
    pending = [root]
    while pending:
        folder = pending.pop()
        try:
            folder_details = folder.lstat()
        except FileNotFoundError:
            if allow_transient_missing and folder != root:
                continue  # A listed subdirectory disappeared before descent.
            raise
        folder_flags = getattr(folder_details, "st_file_attributes", 0) or 0
        if (stat.S_ISLNK(folder_details.st_mode)
                or folder_flags & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise AleappError("ALEAPP output contains a link/reparse point")
        if not stat.S_ISDIR(folder_details.st_mode):
            raise AleappError("ALEAPP output directory is not a regular directory")
        try:
            with os.scandir(folder) as entries:
                for entry in entries:
                    try:
                        details = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        if allow_transient_missing:
                            continue  # An enumerated temporary entry vanished.
                        raise
                    flags = getattr(details, "st_file_attributes", 0) or 0
                    if (stat.S_ISLNK(details.st_mode)
                            or flags & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
                        raise AleappError("ALEAPP output contains a link/reparse point")
                    if stat.S_ISDIR(details.st_mode):
                        pending.append(Path(entry.path))
                    elif stat.S_ISREG(details.st_mode):
                        total += details.st_size
                        count += 1
                        if limit_bytes is not None and total > limit_bytes and not full_count:
                            return total, count
                    else:
                        raise AleappError("ALEAPP output contains an unsupported file type")
        except FileNotFoundError:
            if allow_transient_missing and folder != root:
                continue  # A listed subdirectory disappeared before scandir.
            raise
    return total, count


def _stop_process_tree(process: subprocess.Popen) -> None:
    """Stop ALEAPP and any children, not unrelated Python or ADB processes."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        # ALEAPP may spawn helpers. Killing only the parent can leave writers.
        try:
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL, timeout=20, check=False
            )
        except (OSError, subprocess.SubprocessError):
            process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=3)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


class AleappRunner:
    """Invoke a trusted ALEAPP CLI or Python entrypoint with monitoring."""

    def __init__(
        self,
        executable: str | Path,
        *,
        tool_version: str | None = None,
        distribution_sha256: str | None = None
    ):
        candidate = Path(executable).expanduser()
        if candidate.is_file():
            resolved = candidate.resolve()
        else:
            command = shutil.which(str(executable))
            if command is None:
                raise AleappError("ALEAPP executable or script was not found: " + str(executable))
            resolved = Path(command).resolve()
        if not resolved.is_file():
            raise AleappError("ALEAPP executable or script is not a file: " + str(resolved))
        if resolved.suffix.lower() == ".py":
            self.command = [sys.executable, str(resolved)]
        else:
            self.command = [str(resolved)]
        self.working_directory = resolved.parent
        self.tool_version = tool_version
        self.distribution_sha256 = distribution_sha256

    def run(
        self,
        source_directory: Path,
        report_directory: Path,
        timeout_seconds: int | None = 0,
        *,
        max_output_mb: int | None = 0,
        min_free_mb: int = 4096,
        monitor_seconds: float = 10,
        profile_path: Path | None = None,
        progress_callback=None,
        parser_input_integrity_scope: str = "candidate_baselines_only_not_all_aleapp_inputs",
    ) -> AleappResult:
        """Run ALEAPP in filesystem mode and supervise its entire process tree.

        Forensic caveat: input is a *live directory*, not an atomic snapshot.
        The runner never claims all ALEAPP input files are in AURIX's manifest.
        """
        # Zero or None means unlimited. Positive values opt in to monitoring
        # limits. Disk-space protection is independent and remains enabled.
        if (timeout_seconds is not None and timeout_seconds < 0
                or max_output_mb is not None and max_output_mb < 0
                or min_free_mb < 0):
            raise ValueError("ALEAPP time/output limits must be nonnegative")
        timeout_seconds = None if timeout_seconds in (None, 0) else timeout_seconds
        max_output_mb = None if max_output_mb in (None, 0) else max_output_mb
        if monitor_seconds <= 0:
            raise ValueError("monitor_seconds must be positive")

        source = Path(source_directory).resolve()
        if not source.is_dir():
            raise AleappError("ALEAPP input must be an existing directory: " + str(source))
        report = Path(report_directory).resolve()
        if source == report or source in report.parents or report in source.parents:
            raise AleappError("ALEAPP output must not overlap its input directory: " + str(report))
        if not report.parent.is_dir():
            raise AleappError("ALEAPP case output directory does not exist")
        free = shutil.disk_usage(report.parent).free
        if free < min_free_mb * 1024 * 1024:
            raise AleappError("Insufficient free space before starting ALEAPP")

        profile_hash = None
        if profile_path is not None:
            import hashlib
            profile = Path(profile_path).expanduser().resolve(strict=True)
            if not profile.is_file() or profile.suffix.lower() != ".alprofile":
                raise AleappError("ALEAPP profile must be an existing .alprofile file")
            if profile.stat().st_size > 10 * 1024 * 1024:
                raise AleappError("ALEAPP profile exceeds the 10 MiB safety limit")
            raw_profile = profile.read_bytes()
            try:
                profile_data = json.loads(raw_profile)
            except (UnicodeError, json.JSONDecodeError) as error:
                raise AleappError("Invalid ALEAPP profile JSON") from error
            if (not isinstance(profile_data, dict)
                    or profile_data.get("leapp") != "aleapp"
                    or profile_data.get("format_version") != 1
                    or not isinstance(profile_data.get("plugins"), list)
                    or not profile_data["plugins"]
                    or any(not isinstance(plugin, str) or not plugin.strip()
                           for plugin in profile_data["plugins"])):
                raise AleappError("ALEAPP profile must contain nonempty valid ALEAPP plugin names")
            profile_hash = hashlib.sha256(raw_profile).hexdigest()

        report.mkdir(parents=True, exist_ok=False)
        log_path = report / "aleapp.log"
        progress_path = report.parent / "aleapp_progress.json"
        command = [*self.command, "-t", "fs", "-i", str(source), "-o", str(report)]
        if profile_path is not None:
            command.extend(["-m", str(profile)])
        started = time.monotonic()
        status = "failed"
        reason = None
        monitor_error_detail = None
        exit_code = None
        output_bytes = 0
        output_files = 0
        limit_bytes = None if max_output_mb is None else max_output_mb * 1024 * 1024
        process = None

        def heartbeat(current_status: str, *, full_count: bool = False):
            nonlocal output_bytes, output_files
            output_bytes, output_files = _scan_output(
                report,
                limit_bytes,
                full_count=full_count,
                allow_transient_missing=(current_status == "running"),
            )
            elapsed = round(time.monotonic() - started, 2)
            state = {
                "status": current_status,
                "elapsed_seconds": elapsed,
                "output_mb": round(output_bytes / 1024 / 1024, 2),
                "output_files": output_files,
                "output_limit_mb": max_output_mb,
                "free_disk_mb": round(shutil.disk_usage(report).free / 1024 / 1024, 2),
                "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            }
            _write_json_atomic(progress_path, state)
            if progress_callback is not None:
                progress_callback(state)
            return state

        try:
            with log_path.open("xb") as log:
                try:
                    flags = (subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0)
                    process = subprocess.Popen(
                        command, cwd=self.working_directory,
                        stdin=subprocess.DEVNULL, stdout=log,
                        stderr=subprocess.STDOUT,
                        creationflags=flags,
                        start_new_session=(os.name != "nt"),
                    )
                    next_check = 0.0
                    while True:
                        if timeout_seconds is not None and time.monotonic() - started >= timeout_seconds:
                            status, reason = "timed_out", "ALEAPP exceeded maximum runtime"
                            break
                        if time.monotonic() >= next_check:
                            state = heartbeat("running")
                            if limit_bytes is not None and output_bytes > limit_bytes:
                                status, reason = "output_limit_exceeded", "ALEAPP output budget exceeded"
                                break
                            if state["free_disk_mb"] * 1024 * 1024 < min_free_mb * 1024 * 1024:
                                status, reason = "disk_space_low", "Available disk space below safe threshold"
                                break
                            next_check = time.monotonic() + monitor_seconds
                        code = process.poll()
                        if code is not None:
                            exit_code = code
                            status = "completed" if code == 0 else "failed"
                            reason = None if code == 0 else "ALEAPP returned a nonzero exit code"
                            break
                        time.sleep(min(.25, max(.01, next_check - time.monotonic())))
                except KeyboardInterrupt:
                    status, reason = "interrupted", "Interrupted by operator"
                except (OSError, AleappError) as error:
                    status, reason = "monitor_failed", type(error).__name__
                    monitor_error_detail = (
                        f"{type(error).__name__}: {error}".replace("\r", " ").replace("\n", " ")[:1000]
                    )
                finally:
                    if process is not None:
                        _stop_process_tree(process)
                        if exit_code is None:
                            exit_code = process.returncode
            # Output must be checked even if the subprocess exited quickly.
            try:
                heartbeat(status, full_count=True)
                if limit_bytes is not None and output_bytes > limit_bytes:
                    status, reason = "output_limit_exceeded", "ALEAPP output budget exceeded"
                if (shutil.disk_usage(report).free < min_free_mb * 1024 * 1024
                        and status == "completed"):
                    status, reason = "disk_space_low", "Available disk space below safe threshold"
            except (OSError, AleappError) as error:
                status, reason = "monitor_failed", "Unable to inspect ALEAPP output safely"
                monitor_error_detail = (
                    f"{type(error).__name__}: {error}".replace("\r", " ").replace("\n", " ")[:1000]
                )
            # Ensure progress file records the final status too.
            state = {
                "status": status,
                "reason": reason,
                # Keep the failure path/message available for local diagnosis
                # while preserving the stable reason code in the manifest.
                **({"monitor_error_detail": monitor_error_detail} if monitor_error_detail else {}),
                "elapsed_seconds": round(time.monotonic() - started, 2),
                "output_mb": round(output_bytes / 1024 / 1024, 2),
                "output_files": output_files,
                "output_limit_mb": max_output_mb,
                "free_disk_mb": round(shutil.disk_usage(report).free / 1024 / 1024, 2),
                "updated_at_utc": datetime.now(timezone.utc).isoformat(),
            }
            _write_json_atomic(progress_path, state)
        except OSError as error:
            raise AleappError("Could not create ALEAPP log or progress file: " + str(error)) from error

        return AleappResult(
            status=status, exit_code=exit_code,
            report_directory=str(report), log_file=str(log_path),
            tool_version=self.tool_version,
            distribution_sha256=self.distribution_sha256,
            reason=reason, output_bytes=output_bytes, output_files=output_files,
            elapsed_seconds=round(time.monotonic() - started, 2),
            profile_sha256=profile_hash,
            parser_input_integrity_scope=parser_input_integrity_scope,
            configured_output_limit_mb=max_output_mb,
            configured_timeout_seconds=timeout_seconds,
            min_free_space_mb=min_free_mb,
        )


def attach_analysis_state(manifest_path: Path, status: str, *, detail: str | None = None) -> None:
    """Persist a pre-run or setup-failure status; no invented completion claims."""
    manifest_path = Path(manifest_path)
    with manifest_path.open("r", encoding="utf-8") as source:
        manifest = json.load(source)
    manifest["analysis"] = {"tool": "ALEAPP", "status": status, "reason": detail}
    _write_json_atomic(manifest_path, manifest)


def attach_analysis_result(manifest_path: Path, result: AleappResult) -> None:
    """Atomically record the final ALEAPP execution result."""
    manifest_path = Path(manifest_path)
    with manifest_path.open("r", encoding="utf-8") as source:
        manifest = json.load(source)
    manifest["analysis"] = {
        "tool": "ALEAPP",
        **result.as_manifest_record(manifest_path.parent),
    }
    if result.status != "completed":
        manifest.setdefault("warnings", []).append(
            "ALEAPP analysis did not complete: " + result.status
        )
    _write_json_atomic(manifest_path, manifest)
