"""Execution boundary. Live effects happen only after safeguards pass.

Tests inject recording fakes. Host isolation is never performed.
"""

from __future__ import annotations

import os
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from engine.response.types import DecisionStatus, ResponseAction, ResponseDecision


@dataclass
class ExecutionResult:
    executed: bool
    success: bool
    status: DecisionStatus
    detail: str
    extras: dict[str, str] = field(default_factory=dict)


class ProcessKiller:
    def terminate(self, pid: int) -> ExecutionResult:
        raise NotImplementedError


class FileQuarantiner:
    def quarantine(self, source: Path, destination_dir: Path) -> ExecutionResult:
        raise NotImplementedError


class RecordingProcessKiller(ProcessKiller):
    """Test double. Records requests and never signals a real process."""

    def __init__(self, *, succeed: bool = True, detail: str = "fake terminate") -> None:
        self.calls: list[int] = []
        self.succeed = succeed
        self.detail = detail

    def terminate(self, pid: int) -> ExecutionResult:
        self.calls.append(pid)
        if self.succeed:
            return ExecutionResult(True, True, DecisionStatus.EXECUTED, self.detail, {"pid": str(pid)})
        return ExecutionResult(True, False, DecisionStatus.FAILED, self.detail, {"pid": str(pid)})


class RecordingFileQuarantiner(FileQuarantiner):
    """Test double. Never moves files."""

    def __init__(self, *, succeed: bool = True, detail: str = "fake quarantine") -> None:
        self.calls: list[str] = []
        self.succeed = succeed
        self.detail = detail

    def quarantine(self, source: Path, destination_dir: Path) -> ExecutionResult:
        self.calls.append(str(source))
        dest = destination_dir / f"fake-{source.name}"
        if self.succeed:
            return ExecutionResult(True, True, DecisionStatus.EXECUTED, self.detail, {"destination": str(dest)})
        return ExecutionResult(True, False, DecisionStatus.FAILED, self.detail, {"destination": str(dest)})


class LiveProcessKiller(ProcessKiller):
    """SIGTERM only. Callers must already have passed safeguards."""

    def terminate(self, pid: int) -> ExecutionResult:
        try:
            os.kill(pid, 15)
        except ProcessLookupError:
            return ExecutionResult(
                True, False, DecisionStatus.FAILED, f"PID {pid} vanished before signal", {"pid": str(pid)}
            )
        except PermissionError:
            return ExecutionResult(
                True, False, DecisionStatus.FAILED, f"permission denied signaling PID {pid}", {"pid": str(pid)}
            )
        except OSError as exc:
            return ExecutionResult(True, False, DecisionStatus.FAILED, f"os.kill failed: {exc}", {"pid": str(pid)})
        return ExecutionResult(True, True, DecisionStatus.EXECUTED, f"sent SIGTERM to PID {pid}", {"pid": str(pid)})


def unique_quarantine_path(source: Path, destination_dir: Path) -> Path:
    """Collision-safe quarantine destination. Never overwrites an existing file."""

    destination_dir.mkdir(parents=True, exist_ok=True)
    for length in (12, 12, 32, 32):
        candidate = destination_dir / f"{source.stem}-{uuid.uuid4().hex[:length]}{source.suffix}"
        if not candidate.exists():
            return candidate
    raise FileExistsError(f"could not allocate a unique quarantine name under {destination_dir}")


class LiveFileQuarantiner(FileQuarantiner):
    """Move one regular file into quarantine. No deletes, no recursion."""

    def quarantine(self, source: Path, destination_dir: Path) -> ExecutionResult:
        if source.is_symlink():
            return ExecutionResult(False, False, DecisionStatus.REFUSED, "refusing symlink at execution time", {})
        if not source.is_file():
            return ExecutionResult(False, False, DecisionStatus.FAILED, "source is not a regular file", {})
        try:
            destination = unique_quarantine_path(source, destination_dir)
        except OSError as exc:
            return ExecutionResult(False, False, DecisionStatus.UNAVAILABLE, f"quarantine destination unavailable: {exc}", {})
        try:
            shutil.move(str(source), str(destination))
        except OSError as exc:
            return ExecutionResult(True, False, DecisionStatus.FAILED, f"move failed: {exc}", {})
        return ExecutionResult(
            True,
            True,
            DecisionStatus.EXECUTED,
            f"moved to {destination}",
            {"destination": str(destination)},
        )


def execute_action(
    decision: ResponseDecision,
    *,
    process_killer: ProcessKiller | None,
    file_quarantiner: FileQuarantiner | None,
    quarantine_dir: Path,
) -> ExecutionResult:
    if decision.action is ResponseAction.ISOLATE_HOST:
        return ExecutionResult(
            False,
            False,
            DecisionStatus.UNAVAILABLE,
            "host isolation is not implemented; firewall rules are never modified",
        )
    if decision.action is ResponseAction.TERMINATE_PROCESS:
        if process_killer is None:
            return ExecutionResult(False, False, DecisionStatus.UNAVAILABLE, "no process killer bound")
        pid = int(decision.target or "0")
        return process_killer.terminate(pid)
    if decision.action is ResponseAction.QUARANTINE_FILE:
        if file_quarantiner is None:
            return ExecutionResult(False, False, DecisionStatus.UNAVAILABLE, "no quarantiner bound")
        return file_quarantiner.quarantine(Path(decision.target or ""), quarantine_dir)
    return ExecutionResult(False, False, DecisionStatus.PROPOSED, "advisory action has no execution backend")
