"""Host telemetry. Slice 3A implements read-only process sampling."""

from engine.monitoring.host.auth import AuthSnapshot, collect_auth_snapshot
from engine.monitoring.host.persistence import PersistenceSnapshot, collect_persistence_snapshot
from engine.monitoring.host.processes import (
    HostProcessSampler,
    ProcessObservation,
    build_host_envelope,
    observe_pid,
    observe_process,
    observe_self,
)

__all__ = [
    "AuthSnapshot",
    "HostProcessSampler",
    "PersistenceSnapshot",
    "ProcessObservation",
    "build_host_envelope",
    "collect_auth_snapshot",
    "collect_persistence_snapshot",
    "observe_pid",
    "observe_process",
    "observe_self",
]
