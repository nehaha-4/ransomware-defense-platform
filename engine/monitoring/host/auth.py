"""Read-only authentication telemetry contract.

Slice 3A does not parse utmp/wtmp/journal or modify accounts. Login sessions are
read via psutil when that API works; otherwise unavailability is reported.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

import psutil


@dataclass(frozen=True)
class LoginSession:
    username: str | None
    terminal: str | None
    host: str | None
    started: datetime | None


@dataclass(frozen=True)
class AuthSnapshot:
    available: bool
    sessions: tuple[LoginSession, ...]
    reason: str | None = None


def collect_auth_snapshot() -> AuthSnapshot:
    """Return current login sessions from psutil, or a clean unavailable result."""

    try:
        raw_users = psutil.users()
    except (psutil.Error, OSError) as exc:
        return AuthSnapshot(available=False, sessions=(), reason=str(exc))

    sessions: list[LoginSession] = []
    for entry in raw_users:
        started_raw = getattr(entry, "started", None)
        started: datetime | None
        if started_raw:
            try:
                started = datetime.fromtimestamp(float(started_raw), tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                started = None
        else:
            started = None
        username = getattr(entry, "name", None) or None
        terminal = getattr(entry, "terminal", None) or None
        host = getattr(entry, "host", None) or None
        sessions.append(
            LoginSession(username=username, terminal=terminal, host=host, started=started)
        )
    return AuthSnapshot(available=True, sessions=tuple(sessions), reason=None)
