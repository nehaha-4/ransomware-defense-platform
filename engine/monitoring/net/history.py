"""Persist host socket observations and skip unchanged repeats inside one sample interval."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from engine.monitoring.net.conn_tracker import ConnectionObservation
from rdp_common.schemas.events import EventEnvelope
from services.api.app.db.models import NetworkObservation


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def observation_key(host_id: str, observed: ConnectionObservation, process_name: str | None) -> str:
    return "|".join(
        [
            host_id,
            observed.protocol,
            observed.local_addr,
            str(observed.local_port),
            observed.remote_addr or "",
            "" if observed.remote_port is None else str(observed.remote_port),
            "" if observed.pid is None else str(observed.pid),
            observed.status or "",
            process_name or "",
        ]
    )


def record_network_observation(
    session: Session,
    envelope: EventEnvelope,
    observed: ConnectionObservation,
    *,
    process_name: str | None = None,
    min_interval: timedelta = timedelta(seconds=10),
) -> NetworkObservation | None:
    """Store a new socket observation. An unchanged key inside `min_interval` is not inserted again."""

    existing_event = session.scalar(select(NetworkObservation).where(NetworkObservation.event_id == envelope.event_id))
    if existing_event is not None:
        return existing_event
    key = observation_key(envelope.host_id, observed, process_name)
    previous = session.scalar(
        select(NetworkObservation)
        .where(NetworkObservation.observation_key == key)
        .order_by(NetworkObservation.observed_at.desc())
        .limit(1)
    )
    if previous is not None and _as_utc(envelope.timestamp) - _as_utc(previous.observed_at) < min_interval:
        return None
    payload = envelope.payload
    row = NetworkObservation(
        event_id=envelope.event_id,
        host_id=envelope.host_id,
        observed_at=envelope.timestamp,
        protocol=observed.protocol,
        local_addr=observed.local_addr,
        local_port=observed.local_port,
        remote_addr=observed.remote_addr,
        remote_port=observed.remote_port,
        status=observed.status,
        pid=observed.pid,
        process_name=process_name,
        bytes_sent=getattr(payload, "bytes_sent", None),
        bytes_recv=getattr(payload, "bytes_recv", None),
        observation_key=key,
        sensor="psutil.net_connections",
        collection_note=(
            "Host socket metadata only. Per-flow bytes, DNS queries, TLS details, "
            "and packet capture were not collected."
        ),
    )
    try:
        with session.begin_nested():
            session.add(row)
            session.flush()
    except IntegrityError:
        return session.scalar(select(NetworkObservation).where(NetworkObservation.event_id == envelope.event_id))
    return row


def record_network_envelope(
    session: Session,
    envelope: EventEnvelope,
    *,
    process_name: str | None = None,
    min_interval: timedelta = timedelta(seconds=10),
) -> NetworkObservation | None:
    payload = envelope.payload
    remote = getattr(payload, "remote_addr", None)
    observed = ConnectionObservation(
        protocol=str(payload.protocol),
        local_addr=str(payload.local_addr),
        local_port=int(payload.local_port),
        remote_addr=None if remote is None else str(remote),
        remote_port=payload.remote_port,
        status=payload.status,
        pid=payload.pid,
        family="inet",
        observed_at=envelope.timestamp,
    )
    return record_network_observation(
        session,
        envelope,
        observed,
        process_name=process_name,
        min_interval=min_interval,
    )


def list_network_observations(session: Session, *, limit: int = 100, offset: int = 0) -> list[NetworkObservation]:
    return list(
        session.scalars(
            select(NetworkObservation).order_by(NetworkObservation.observed_at.desc()).offset(offset).limit(limit)
        ).all()
    )


def network_event_dict(row: NetworkObservation) -> dict[str, object]:
    return _network_item(
        item_id=str(row.event_id),
        timestamp=row.observed_at.isoformat(),
        host_id=row.host_id,
        src_ip=row.local_addr,
        src_port=row.local_port,
        dst_ip=row.remote_addr,
        dst_port=row.remote_port,
        protocol=row.protocol,
        status=row.status,
        pid=row.pid,
        process_name=row.process_name,
        bytes_sent=row.bytes_sent,
        bytes_recv=row.bytes_recv,
        sensor=row.sensor,
        collection_note=row.collection_note,
    )


def network_event_from_live(
    observed: ConnectionObservation,
    *,
    host_id: str,
    process_name: str | None = None,
    item_id: str | None = None,
) -> dict[str, object]:
    """One live socket. Byte counters stay null because psutil does not report them."""

    key = item_id or f"live:{observation_key(host_id, observed, process_name)}"
    return _network_item(
        item_id=key,
        timestamp=observed.observed_at.isoformat(),
        host_id=host_id,
        src_ip=observed.local_addr,
        src_port=observed.local_port,
        dst_ip=observed.remote_addr,
        dst_port=observed.remote_port,
        protocol=observed.protocol,
        status=observed.status,
        pid=observed.pid,
        process_name=process_name,
        bytes_sent=None,
        bytes_recv=None,
        sensor="psutil.net_connections",
        collection_note="Live host socket snapshot. This row was read from the operating system, not from stored history.",
    )


def _network_item(
    *,
    item_id: str,
    timestamp: str,
    host_id: str,
    src_ip: str,
    src_port: int,
    dst_ip: str | None,
    dst_port: int | None,
    protocol: str,
    status: str | None,
    pid: int | None,
    process_name: str | None,
    bytes_sent: int | None,
    bytes_recv: int | None,
    sensor: str,
    collection_note: str,
) -> dict[str, object]:
    return {
        "id": item_id,
        "timestamp": timestamp,
        "host_id": host_id,
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "status": status,
        "pid": pid,
        "process_name": process_name,
        "bytes_sent": bytes_sent,
        "bytes_recv": bytes_recv,
        "direction": None,
        "direction_note": "psutil.net_connections does not report direction",
        "sensor": sensor,
        "collection_note": collection_note,
        "threat_score": None,
    }
