"""Persist filesystem observations independently of risk scores.

Previous entropy comes only from an earlier stored measurement of the same path.
A missing previous measurement stays null. It is never stored as zero.
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from engine.monitoring.fs.file_features import ObservedFile
from rdp_common.schemas.events import EventEnvelope
from services.api.app.db.models import FileEntropyEvent


def _sha256_if_small(path: str, size: int | None, max_bytes: int) -> str | None:
    if size is None or size < 0 or size > max_bytes:
        return None
    target = Path(path)
    try:
        if target.is_symlink() or not target.is_file():
            return None
        digest = hashlib.sha256()
        with target.open("rb") as handle:
            remaining = size
            while remaining > 0:
                chunk = handle.read(min(65536, remaining))
                if not chunk:
                    break
                digest.update(chunk)
                remaining -= len(chunk)
    except OSError:
        return None
    return digest.hexdigest()


def _previous(session: Session, host_id: str, path: str, observed_at: datetime) -> FileEntropyEvent | None:
    return session.scalar(
        select(FileEntropyEvent)
        .where(
            FileEntropyEvent.host_id == host_id,
            FileEntropyEvent.path == path,
            FileEntropyEvent.observed_at < observed_at,
        )
        .order_by(FileEntropyEvent.observed_at.desc())
        .limit(1)
    )


def record_file_observation(
    session: Session,
    envelope: EventEnvelope,
    observed: ObservedFile,
    *,
    hash_max_bytes: int = 1_048_576,
    sensor: str = "watchdog",
) -> FileEntropyEvent:
    """Insert one file event. Repeating the same envelope id returns the stored row."""

    existing = session.scalar(select(FileEntropyEvent).where(FileEntropyEvent.event_id == envelope.event_id))
    if existing is not None:
        return existing
    prior = _previous(session, envelope.host_id, observed.path, envelope.timestamp)
    if prior is None and observed.previous_path:
        prior = _previous(session, envelope.host_id, observed.previous_path, envelope.timestamp)
    entropy_before = prior.entropy_after if prior is not None else None
    size_before = prior.size_after if prior is not None else None
    entropy_after = observed.entropy
    delta = None
    if entropy_before is not None and entropy_after is not None:
        delta = entropy_after - entropy_before
    row = FileEntropyEvent(
        event_id=envelope.event_id,
        host_id=envelope.host_id,
        path=observed.path,
        previous_path=observed.previous_path,
        operation=observed.operation.value,
        extension=observed.extension,
        size_before=size_before,
        size_after=observed.size_bytes,
        entropy_before=entropy_before,
        entropy_after=entropy_after,
        entropy_delta=delta,
        measurement_mode=observed.measurement_mode,
        bytes_measured=observed.bytes_measured,
        sample_layout=observed.sample_layout,
        measurement_error=observed.entropy_error,
        content_sha256=_sha256_if_small(observed.path, observed.size_bytes, hash_max_bytes),
        sensor=sensor,
        observed_at=envelope.timestamp,
    )
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError:
        found = session.scalar(select(FileEntropyEvent).where(FileEntropyEvent.event_id == envelope.event_id))
        if found is None:
            raise
        return found
    return row


def list_file_events(
    session: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    operation: str | None = None,
    path_prefix: str | None = None,
    min_abs_delta: float | None = None,
) -> list[FileEntropyEvent]:
    query = select(FileEntropyEvent).order_by(FileEntropyEvent.observed_at.desc())
    if operation:
        query = query.where(FileEntropyEvent.operation == operation)
    if path_prefix:
        # PostgreSQL treats backslash as the LIKE escape character. Windows paths
        # must be escaped or a directory filter drops every stored row.
        query = query.where(FileEntropyEvent.path.startswith(path_prefix, autoescape=True))
    if min_abs_delta is not None:
        query = query.where(FileEntropyEvent.entropy_delta.is_not(None))
        query = query.where(
            (FileEntropyEvent.entropy_delta >= min_abs_delta) | (FileEntropyEvent.entropy_delta <= -min_abs_delta)
        )
    return list(session.scalars(query.offset(offset).limit(limit)).all())


_ENTROPY_SCALE = "0-8 bits per byte, Shannon entropy of file bytes"


def file_event_dict(row: FileEntropyEvent) -> dict[str, object]:
    return {
        "id": str(row.event_id),
        "timestamp": row.observed_at.isoformat(),
        "event": row.operation,
        "path": row.path,
        "previous_path": row.previous_path,
        "extension": row.extension,
        "size_before": row.size_before,
        "size_after": row.size_after,
        "entropy_before": row.entropy_before,
        "entropy_after": row.entropy_after,
        "entropy_delta": row.entropy_delta,
        "measurement_mode": row.measurement_mode,
        "measurement_error": row.measurement_error,
        "bytes_measured": row.bytes_measured,
        "sample_layout": row.sample_layout,
        "content_sha256": row.content_sha256,
        "sensor": row.sensor,
        "host_id": row.host_id,
        "entropy_scale": _ENTROPY_SCALE,
        "risk_score": None,
    }


def stream_file_event_dict(envelope: EventEnvelope) -> dict[str, object] | None:
    """Map a verified file envelope onto the history response.

    The stream stores the measured entropy, not the sampling mode. `stream` means
    the value came from that event. It is not relabeled as an exact or sampled read.
    """

    payload = envelope.payload
    path = getattr(payload, "path", None)
    operation = getattr(payload, "operation", None)
    if not path or operation is None or envelope.kind.value != "file":
        return None
    entropy = getattr(payload, "entropy", None)
    operation_value = operation.value if hasattr(operation, "value") else str(operation)
    return {
        "id": str(envelope.event_id),
        "timestamp": envelope.timestamp.isoformat(),
        "event": operation_value,
        "path": str(path),
        "previous_path": getattr(payload, "previous_path", None),
        "extension": getattr(payload, "extension", None),
        "size_before": None,
        "size_after": getattr(payload, "size_bytes", None),
        "entropy_before": None,
        "entropy_after": entropy,
        "entropy_delta": None,
        "measurement_mode": "stream" if entropy is not None else "unavailable",
        "measurement_error": None if entropy is not None else "entropy was not present on the file event",
        "bytes_measured": 0,
        "sample_layout": None,
        "content_sha256": None,
        "sensor": "file.events",
        "host_id": envelope.host_id,
        "entropy_scale": _ENTROPY_SCALE,
        "risk_score": None,
    }


def merge_file_events(stored: list[dict[str, object]], streamed: list[dict[str, object]]) -> list[dict[str, object]]:
    """Stored rows win when the same event id was also published to the stream."""

    merged: dict[str, dict[str, object]] = {}
    for item in streamed:
        merged[str(item["id"])] = dict(item)
    for item in stored:
        merged[str(item["id"])] = dict(item)
    return list(merged.values())


def _event_time(value: object) -> datetime:
    text = str(value or "")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def attach_entropy_changes(records: list[dict[str, object]]) -> list[dict[str, object]]:
    """Fill a missing previous entropy from the prior event for that path.

    A stored entropy_before is left unchanged. Zero is a real measurement.
    A missing previous value stays null and is not replaced with zero.
    """

    ordered = sorted(records, key=lambda item: _event_time(item.get("timestamp")))
    latest: dict[str, tuple[float | None, int | None]] = {}
    for record in ordered:
        path = str(record.get("path") or "")
        previous_path = record.get("previous_path")
        prior = latest.get(path)
        if prior is None and isinstance(previous_path, str):
            prior = latest.get(previous_path)
        if record.get("entropy_before") is None and prior is not None and prior[0] is not None:
            record["entropy_before"] = prior[0]
            after = record.get("entropy_after")
            if isinstance(after, (int, float)) and record.get("entropy_delta") is None:
                record["entropy_delta"] = float(after) - float(prior[0])
        if record.get("size_before") is None and prior is not None and prior[1] is not None:
            record["size_before"] = prior[1]
        after_entropy = record.get("entropy_after")
        after_size = record.get("size_after")
        latest[path] = (
            float(after_entropy) if isinstance(after_entropy, (int, float)) else None,
            int(after_size) if isinstance(after_size, int) else None,
        )
    ordered.sort(key=lambda item: _event_time(item.get("timestamp")), reverse=True)
    return ordered


def suppress_repeat_events(records: list[dict[str, object]], *, window_seconds: float = 1.0) -> list[dict[str, object]]:
    """Drop a second notification of the same path, operation, size, and entropy.

    The older event is kept so a later real change still has a previous measurement.
    """

    ordered = sorted(records, key=lambda item: _event_time(item.get("timestamp")))
    kept: list[dict[str, object]] = []
    last: dict[str, tuple[datetime, tuple[object, object, object]]] = {}
    for record in ordered:
        path = str(record.get("path") or "").replace("\\", "/").lower()
        stamp = _event_time(record.get("timestamp"))
        signature = (record.get("event"), record.get("entropy_after"), record.get("size_after"))
        previous = last.get(path)
        if previous is not None and previous[1] == signature and abs((stamp - previous[0]).total_seconds()) <= window_seconds:
            continue
        kept.append(record)
        last[path] = (stamp, signature)
    kept.sort(key=lambda item: _event_time(item.get("timestamp")), reverse=True)
    return kept
