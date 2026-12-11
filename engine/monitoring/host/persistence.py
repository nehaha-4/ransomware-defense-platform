"""Read-only persistence-telemetry contract.

Startup-item and autostart enumeration is not implemented in slice 3A.
This module never writes unit files, crontab entries, or registry keys.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PersistenceEntry:
    location: str
    detail: str | None = None


@dataclass(frozen=True)
class PersistenceSnapshot:
    available: bool
    entries: tuple[PersistenceEntry, ...]
    reason: str | None = None


def collect_persistence_snapshot() -> PersistenceSnapshot:
    """Report that persistence enumeration is unavailable in this slice."""

    return PersistenceSnapshot(
        available=False,
        entries=(),
        reason="startup-item enumeration is not implemented in slice 3A",
    )
