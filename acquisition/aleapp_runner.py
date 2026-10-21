"""Run ALEAPP against an acquired Android filesystem directory."""

import json
import os
import shutil
import subprocess
import sys
import uuid

from dataclasses import asdict, dataclass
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

    def as_manifest_record(self, run_directory: Path) -> dict:
        """Return analysis metadata using paths relative to the run."""

        run_directory = Path(run_directory).resolve()

        return {
            **asdict(self),
            "report_directory": Path(
                self.report_directory
            ).relative_to(run_directory).as_posix(),
            "log_file": Path(
                self.log_file
            ).relative_to(run_directory).as_posix(),
            "input_type": "fs",
        }


class AleappRunner:
    """Invoke an installed ALEAPP CLI or Python entrypoint."""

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
                raise AleappError(
                    "ALEAPP executable or script was not found: "
                    + str(executable)
                )
            resolved = Path(command).resolve()

        if not resolved.is_file():
            raise AleappError(
                "ALEAPP executable or script is not a file: "
                + str(resolved)
            )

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
        timeout_seconds: int = 21_600
    ) -> AleappResult:
        """Run ALEAPP in filesystem mode without modifying the source."""

        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")

        source = Path(source_directory).resolve()

        if not source.is_dir():
            raise AleappError(
                "ALEAPP input must be an existing directory: "
                + str(source)
            )

        report = Path(report_directory).resolve()

        if (
            source == report
            or source in report.parents
            or report in source.parents
        ):
            raise AleappError(
                "ALEAPP output must not overlap its input directory: "
                + str(report)
            )

        report.mkdir(parents=True, exist_ok=False)
        log_path = report / "aleapp.log"
        command = [
            *self.command,
            "-t", "fs",
            "-i", str(source),
            "-o", str(report),
        ]

        status = "failed"
        exit_code = None

        with log_path.open("xb") as log:
            try:
                result = subprocess.run(
                    command,
                    cwd=self.working_directory,
                    stdin=subprocess.DEVNULL,
                    stdout=log,
                    stderr=subprocess.STDOUT,
                    timeout=timeout_seconds,
                    check=False,
                )
                exit_code = result.returncode
                if exit_code == 0:
                    status = "completed"

            except subprocess.TimeoutExpired:
                status = "timed_out"

            except OSError as error:
                raise AleappError(
                    "Unable to start ALEAPP at "
                    + self.command[-1]
                    + ": "
                    + str(error)
                ) from error

        return AleappResult(
            status=status,
            exit_code=exit_code,
            report_directory=str(report),
            log_file=str(log_path),
            tool_version=self.tool_version,
            distribution_sha256=self.distribution_sha256,
        )


def attach_analysis_result(
    manifest_path: Path,
    result: AleappResult
) -> None:
    """Atomically add ALEAPP execution metadata to the run manifest."""

    manifest_path = Path(manifest_path)
    run_directory = manifest_path.parent

    with manifest_path.open("r", encoding="utf-8") as source:
        manifest = json.load(source)

    manifest["analysis"] = {
        "tool": "ALEAPP",
        **result.as_manifest_record(run_directory),
    }

    temporary = manifest_path.with_name(
        manifest_path.name + "." + uuid.uuid4().hex + ".tmp"
    )

    try:
        with temporary.open("x", encoding="utf-8") as output:
            json.dump(
                manifest,
                output,
                ensure_ascii=False,
                indent=2
            )
            output.flush()
            os.fsync(output.fileno())

        os.replace(temporary, manifest_path)

    finally:
        temporary.unlink(missing_ok=True)
