"""Deterministic tumbling and sliding time windows.

Windows are aligned to the Unix epoch in UTC. Naive datetimes are rejected.
Empty input produces no fabricated events.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import StrEnum
from math import floor
from typing import Literal

from rdp_common.schemas.events import EventEnvelope

WindowMode = Literal["tumbling", "sliding"]


class WindowName(StrEnum):
    FIVE_SECONDS = "5s"
    THIRTY_SECONDS = "30s"
    FIVE_MINUTES = "5m"


WINDOW_DURATIONS: dict[WindowName, timedelta] = {
    WindowName.FIVE_SECONDS: timedelta(seconds=5),
    WindowName.THIRTY_SECONDS: timedelta(seconds=30),
    WindowName.FIVE_MINUTES: timedelta(minutes=5),
}

ARCHITECTURE_WINDOWS: tuple[WindowName, ...] = (
    WindowName.FIVE_SECONDS,
    WindowName.THIRTY_SECONDS,
    WindowName.FIVE_MINUTES,
)


@dataclass(frozen=True)
class TimeWindow:
    """Half-open interval [start, end) in UTC."""

    name: WindowName
    start: datetime
    end: datetime
    mode: WindowMode

    @property
    def duration(self) -> timedelta:
        return self.end - self.start

    @property
    def duration_seconds(self) -> float:
        return self.duration.total_seconds()


def ensure_aware_utc(timestamp: datetime) -> datetime:
    """Require a timezone-aware timestamp and normalize it to UTC."""

    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("timestamp must be timezone-aware")
    return timestamp.astimezone(timezone.utc)


def duration_for(name: WindowName) -> timedelta:
    return WINDOW_DURATIONS[name]


def tumbling_window(timestamp: datetime, name: WindowName) -> TimeWindow:
    """Return the unique epoch-aligned tumbling window that contains `timestamp`."""

    ts = ensure_aware_utc(timestamp)
    duration = duration_for(name)
    seconds = duration.total_seconds()
    start_epoch = floor(ts.timestamp() / seconds) * seconds
    start = datetime.fromtimestamp(start_epoch, tz=timezone.utc)
    return TimeWindow(name=name, start=start, end=start + duration, mode="tumbling")


def sliding_windows(
    timestamp: datetime,
    name: WindowName,
    *,
    step: timedelta | None = None,
) -> tuple[TimeWindow, ...]:
    """Return epoch-aligned sliding windows of duration D that contain `timestamp`.

    When `step` equals D (the default), this is the same single window as tumbling.
    """

    ts = ensure_aware_utc(timestamp)
    duration = duration_for(name)
    step = step if step is not None else duration
    step_s = step.total_seconds()
    dur_s = duration.total_seconds()
    if step_s <= 0:
        raise ValueError("step must be a positive duration")
    t = ts.timestamp()
    max_start = floor(t / step_s) * step_s
    min_start_exclusive = t - dur_s
    starts: list[float] = []
    start = max_start
    while start > min_start_exclusive:
        starts.append(start)
        start -= step_s
    starts.reverse()
    return tuple(
        TimeWindow(
            name=name,
            start=datetime.fromtimestamp(s, tz=timezone.utc),
            end=datetime.fromtimestamp(s, tz=timezone.utc) + duration,
            mode="sliding",
        )
        for s in starts
    )


def window_contains(window: TimeWindow, timestamp: datetime) -> bool:
    ts = ensure_aware_utc(timestamp)
    start = ensure_aware_utc(window.start)
    end = ensure_aware_utc(window.end)
    return start <= ts < end


def group_into_tumbling_windows(
    envelopes: Sequence[EventEnvelope] | Iterable[EventEnvelope],
    name: WindowName,
) -> dict[TimeWindow, list[EventEnvelope]]:
    """Bucket envelopes by tumbling window. Empty input yields an empty mapping."""

    grouped: dict[TimeWindow, list[EventEnvelope]] = {}
    for envelope in envelopes:
        window = tumbling_window(envelope.timestamp, name)
        grouped.setdefault(window, []).append(envelope)
    return grouped


def empty_windows() -> dict[TimeWindow, list[EventEnvelope]]:
    """Explicit empty grouping: no windows and no invented events."""

    return {}
