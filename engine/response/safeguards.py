"""Fail-closed safeguards. A high score does not authorize execution."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from engine.response.actions import action_class_for
from engine.response.types import ActionClass, ResponseAction
from rdp_common.settings import ResponseConfig


@dataclass
class ProcessView:
    pid: int
    name: str | None = None
    exists: bool = True


@dataclass
class SafeguardVerdict:
    allowed: bool
    reason: str
    dry_run: bool
    authorized: bool


@dataclass
class DuplicateGuard:
    seen: set[tuple[str, str, str]] = field(default_factory=set)

    def check_and_record(self, risk_event_id: str, action: str, target: str) -> bool:
        key = (risk_event_id, action, target)
        if key in self.seen:
            return False
        self.seen.add(key)
        return True


class ProcessLookup:
    def lookup(self, pid: int) -> ProcessView | None:
        raise NotImplementedError


class FakeProcessLookup(ProcessLookup):
    """In-memory lookup for tests. Never inspects the live process table."""

    def __init__(self, processes: dict[int, ProcessView] | None = None) -> None:
        self.processes = processes or {}

    def lookup(self, pid: int) -> ProcessView | None:
        view = self.processes.get(pid)
        if view is None:
            return ProcessView(pid=pid, name=None, exists=False)
        return view


def parse_pid(raw: str | int | None) -> int | None:
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw if raw > 0 else None
    text = str(raw).strip()
    if not text.isdigit():
        return None
    value = int(text)
    return value if value > 0 else None


def effective_dry_run(config: ResponseConfig, *, request_dry_run: bool, execute: bool) -> bool:
    return bool(config.dry_run or request_dry_run or not execute)


def is_protected_process(view: ProcessView, config: ResponseConfig) -> bool:
    if view.pid in config.protected_pids or view.pid <= 1:
        return True
    names = {item.lower() for item in config.protected_process_names}
    return bool(view.name and view.name.lower() in names)


def is_protected_path(path: Path, config: ResponseConfig) -> bool:
    try:
        resolved = path.resolve(strict=False)
    except OSError:
        resolved = path
    for raw in config.protected_paths:
        orig_protected = Path(raw)
        is_root_protected = orig_protected == Path("/")
        try:
            protected = orig_protected.resolve(strict=False)
        except OSError:
            protected = orig_protected
        if resolved == protected:
            return True
        # Listing "/" in config protects the root directory itself, not every descendant.
        if is_root_protected:
            continue
        if protected in resolved.parents:
            return True
    return False


def validate_quarantine_source(path: Path, config: ResponseConfig) -> str | None:
    if not str(path):
        return "quarantine path is empty"
    # Accept POSIX-style absolute paths on non-POSIX platforms (leading '/')
    # Consider POSIX-style absolute paths (leading '/') even on Windows.
    try:
        posix_text = path.as_posix()
    except Exception:
        posix_text = str(path)
    if not path.is_absolute() and not posix_text.startswith("/"):
        return "quarantine path must be absolute"
    if path.is_symlink():
        return "refusing to follow symlink source"
    if is_protected_path(path, config):
        return f"path is protected: {path}"
    if path.exists() and path.is_dir():
        return "refusing to quarantine a directory"
    if not path.exists():
        return "source path does not exist"
    if not path.is_file():
        return "source path is not a regular file"
    return None


def check_action_allowed(
    action: ResponseAction,
    config: ResponseConfig,
    *,
    authorized: bool,
    execute: bool,
    request_dry_run: bool,
    target: str | None,
    process_lookup: ProcessLookup | None = None,
    duplicate_guard: DuplicateGuard | None = None,
    risk_event_id: str = "",
) -> SafeguardVerdict:
    dry_run = effective_dry_run(config, request_dry_run=request_dry_run, execute=execute)
    kind = action_class_for(action)

    if config.allowed_actions and action.value not in config.allowed_actions:
        return SafeguardVerdict(False, f"action {action.value} is not in allowed_actions", dry_run, authorized)

    if duplicate_guard is not None and not duplicate_guard.check_and_record(
        risk_event_id, action.value, target or ""
    ):
        return SafeguardVerdict(False, "duplicate action for this risk event and target", dry_run, authorized)

    if kind is ActionClass.UNAVAILABLE:
        return SafeguardVerdict(
            False,
            "host isolation is unavailable on this platform; firewall rules are never modified",
            dry_run,
            authorized,
        )

    if kind is ActionClass.REQUIRES_AUTHORIZATION:
        if config.authorization_required and not authorized:
            return SafeguardVerdict(False, "explicit authorization is required", dry_run, authorized)
        if execute and not dry_run and action.value not in config.enabled_enforcement_actions:
            return SafeguardVerdict(False, f"{action.value} is not enabled for enforcement", dry_run, authorized)

    if action is ResponseAction.TERMINATE_PROCESS:
        pid = parse_pid(target)
        if pid is None:
            return SafeguardVerdict(
                False, "terminate_process requires a validated positive integer PID", dry_run, authorized
            )
        lookup = process_lookup or FakeProcessLookup()
        view = lookup.lookup(pid)
        if view is None or not view.exists:
            return SafeguardVerdict(False, f"PID {pid} does not exist", dry_run, authorized)
        if is_protected_process(view, config):
            return SafeguardVerdict(False, f"PID {pid} is protected ({view.name or 'unnamed'})", dry_run, authorized)

    if action is ResponseAction.QUARANTINE_FILE:
        if not target:
            return SafeguardVerdict(False, "quarantine_file requires an absolute file path", dry_run, authorized)
        reason = validate_quarantine_source(Path(target), config)
        if reason:
            return SafeguardVerdict(False, reason, dry_run, authorized)

    return SafeguardVerdict(True, "safeguards passed", dry_run, authorized)
