"""Read-only process telemetry via psutil.

This module never kills, suspends, signals, or otherwise modifies processes.
Fields the OS withholds (AccessDenied, zombies, vanished PIDs) are left unset.
Linux has no process GUID; `process_guid` is therefore omitted rather than synthesized.
"""

from __future__ import annotations

import logging
import os
import socket
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import psutil

from engine.bus import RedisStreamBus
from rdp_common.enums import EventKind
from rdp_common.schemas.events import EventEnvelope, HostEvent
from rdp_common.settings import AppConfig
from rdp_common.time import utcnow

logger = logging.getLogger(__name__)

PublishHook = Callable[[EventEnvelope], None]

_UNAVAILABLE = (psutil.AccessDenied, psutil.ZombieProcess, FileNotFoundError, PermissionError, OSError)


@dataclass(frozen=True)
class ProcessObservation:
    """Facts collected from one live process. Missing fields were not provided by the OS."""

    pid: int
    parent_pid: int | None
    name: str | None
    image_path: str | None
    cpu_percent: float | None
    memory_bytes: int | None
    create_time: datetime | None
    file_handles: int | None
    process_guid: None = None
    parent_guid: None = None


def _read(getter: Callable[[], Any]) -> Any | None:
    try:
        value = getter()
    except psutil.NoSuchProcess:
        raise
    except _UNAVAILABLE:
        return None
    if value is None:
        return None
    if isinstance(value, str) and value == "":
        return None
    return value


def _create_time(proc: psutil.Process) -> datetime | None:
    raw = _read(proc.create_time)
    if raw is None:
        return None
    try:
        return datetime.fromtimestamp(float(raw), tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def _file_handles(proc: psutil.Process) -> int | None:
    if hasattr(proc, "num_fds"):
        return _read(proc.num_fds)
    if hasattr(proc, "num_handles"):
        return _read(proc.num_handles)
    return None


def _memory_rss(proc: psutil.Process) -> int | None:
    info = _read(proc.memory_info)
    if info is None:
        return None
    rss = getattr(info, "rss", None)
    if rss is None:
        return None
    return int(rss)


def observe_process(proc: psutil.Process, *, cpu_interval: float = 0.0) -> ProcessObservation | None:
    """Return a snapshot of `proc`, or None if the process no longer exists."""

    try:
        pid = proc.pid
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None
    try:
        with proc.oneshot():
            parent_pid = _read(proc.ppid)
            name = _read(proc.name)
            image_path = _read(proc.exe)
            cpu_percent = _read(lambda: proc.cpu_percent(interval=cpu_interval))
            memory_bytes = _memory_rss(proc)
            create_time = _create_time(proc)
            file_handles = _file_handles(proc)
    except psutil.NoSuchProcess:
        return None
    return ProcessObservation(
        pid=int(pid),
        parent_pid=int(parent_pid) if parent_pid is not None else None,
        name=str(name) if name is not None else None,
        image_path=str(image_path) if image_path is not None else None,
        cpu_percent=float(cpu_percent) if cpu_percent is not None else None,
        memory_bytes=memory_bytes,
        create_time=create_time,
        file_handles=int(file_handles) if file_handles is not None else None,
    )


def observe_pid(pid: int, *, cpu_interval: float = 0.0) -> ProcessObservation | None:
    try:
        proc = psutil.Process(pid)
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return None
    return observe_process(proc, cpu_interval=cpu_interval)


def observe_self(*, cpu_interval: float = 0.0) -> ProcessObservation | None:
    return observe_pid(os.getpid(), cpu_interval=cpu_interval)


def iter_process_observations(*, cpu_interval: float = 0.0) -> Iterator[ProcessObservation]:
    """Yield snapshots for processes that can be opened. Skips PIDs that vanish mid-scan."""

    for proc in psutil.process_iter():
        observed = observe_process(proc, cpu_interval=cpu_interval)
        if observed is not None:
            yield observed


def build_host_envelope(
    observed: ProcessObservation,
    *,
    host_id: str,
    origin: str | None = None,
    simulation_run_id: str | None = None,
) -> EventEnvelope:
    payload = HostEvent(
        pid=observed.pid,
        process_guid=observed.process_guid,
        name=observed.name,
        image_path=observed.image_path,
        parent_pid=observed.parent_pid,
        parent_guid=observed.parent_guid,
        cpu_percent=observed.cpu_percent,
        memory_bytes=observed.memory_bytes,
        file_handles=observed.file_handles,
        create_time=observed.create_time,
    )
    return EventEnvelope(
        timestamp=utcnow(),
        host_id=host_id,
        process_guid=observed.process_guid,
        kind=EventKind.HOST,
        payload=payload,
        origin=origin,
        simulation_run_id=simulation_run_id,
    )


class HostProcessSampler:
    """Sample live processes and publish HostEvent envelopes. Read-only."""

    def __init__(
        self,
        *,
        host_id: str,
        bus: RedisStreamBus | None = None,
        cpu_interval: float = 0.0,
        on_envelope: PublishHook | None = None,
        origin: str | None = None,
        simulation_run_id: str | None = None,
    ) -> None:
        if not host_id:
            raise ValueError("host_id must be a non-empty string")
        self._host_id = host_id
        self._bus = bus
        self._cpu_interval = cpu_interval
        self._on_envelope = on_envelope
        self._origin = origin
        self._simulation_run_id = simulation_run_id

    @classmethod
    def from_config(
        cls,
        config: AppConfig,
        *,
        bus: RedisStreamBus | None = None,
        on_envelope: PublishHook | None = None,
    ) -> HostProcessSampler:
        host_id = config.monitoring.host_id.strip() or socket.gethostname()
        return cls(
            host_id=host_id,
            bus=bus,
            cpu_interval=config.monitoring.host.cpu_interval_seconds,
            on_envelope=on_envelope,
        )

    @property
    def host_id(self) -> str:
        return self._host_id

    def emit(self, observed: ProcessObservation) -> EventEnvelope:
        envelope = build_host_envelope(
            observed,
            host_id=self._host_id,
            origin=self._origin,
            simulation_run_id=self._simulation_run_id,
        )
        if self._on_envelope is not None:
            self._on_envelope(envelope)
        if self._bus is not None:
            self._bus.publish(envelope)
        return envelope

    def sample_pid(self, pid: int) -> EventEnvelope | None:
        observed = observe_pid(pid, cpu_interval=self._cpu_interval)
        if observed is None:
            return None
        return self.emit(observed)

    def sample_self(self) -> EventEnvelope | None:
        observed = observe_self(cpu_interval=self._cpu_interval)
        if observed is None:
            return None
        return self.emit(observed)

    def sample_all(self) -> list[EventEnvelope]:
        envelopes: list[EventEnvelope] = []
        for observed in iter_process_observations(cpu_interval=self._cpu_interval):
            envelopes.append(self.emit(observed))
        return envelopes
