"""Historical file-entropy and network observations, plus incident evidence."""

from __future__ import annotations

import logging
import os
import re
import socket
from collections import Counter
from collections.abc import Iterator
from uuid import UUID

import redis
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from engine.bus import EnvelopeCodec
from engine.forensics.assemble import assemble_incident
from engine.monitoring.fs.history import (
    attach_entropy_changes,
    file_event_dict,
    list_file_events,
    merge_file_events,
    stream_file_event_dict,
    suppress_repeat_events,
)
from engine.monitoring.net.anomalies import FlowView, evaluate_anomalies
from engine.monitoring.net.conn_tracker import collect_connections
from engine.monitoring.net.dns import collect_dns_snapshot
from engine.monitoring.net.history import list_network_observations, network_event_dict, network_event_from_live
from rdp_common.crypto import verify_envelope
from rdp_common.schemas.events import EventEnvelope
from rdp_common.settings import AppConfig
from services.api.app.db.session import create_db_engine, session_factory
from services.api.app.settings import get_settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api")

_STORAGE_FILE = "File entropy storage is unavailable. Apply the database migrations so file_entropy_events exists."
_STORAGE_NET = "Network observation storage is unavailable. Apply the database migrations so network_observations exists."


def get_telemetry_session() -> Iterator[Session]:
    settings = get_settings()
    factory = session_factory(create_db_engine(settings))
    session = factory()
    try:
        yield session
    finally:
        session.close()


def _read_verified_envelopes(settings: AppConfig, stream: str, limit: int, *, client=None) -> tuple[list[EventEnvelope], str | None]:
    """Read a bounded tail of a Redis stream. Failures stay visible to the caller."""

    if os.environ.get("RDP_STANDALONE") == "1":
        return [], None  # single-process mode: no event bus

    if limit < 1:
        return [], None
    if not settings.hmac_secret:
        return [], "HMAC secret is not configured, so stream events were not verified."
    try:
        reader = client or redis.Redis.from_url(settings.redis_url, decode_responses=True)
        raw = reader.xrevrange(stream, count=limit)
    except Exception as exc:
        logger.warning("event stream %s could not be read: %s", stream, exc)
        return [], "The event stream could not be read."
    codec = EnvelopeCodec()
    envelopes: list[EventEnvelope] = []
    rejected = 0
    for message_id, fields in raw:
        try:
            envelope = codec.decode(fields)
            if not verify_envelope(envelope, settings.hmac_secret):
                logger.warning("HMAC verification failed for stream id=%s", message_id)
                rejected += 1
                continue
        except Exception:
            logger.warning("skipped unreadable stream message id=%s", message_id, exc_info=True)
            rejected += 1
            continue
        envelopes.append(envelope)
    issue = "Some file stream messages failed validation or HMAC verification and were ignored." if rejected else None
    return envelopes, issue


def _read_simulation_file_envelopes(settings: AppConfig, limit: int) -> tuple[list[EventEnvelope], str | None]:
    """Read bounded, HMAC-verified tails from the isolated simulation file streams."""

    if os.environ.get("RDP_STANDALONE") == "1":
        return [], None  # single-process mode: no event bus

    if limit < 1:
        return [], None
    if not settings.hmac_secret:
        return [], "HMAC secret is not configured, so simulation stream events were not verified."
    try:
        client = redis.Redis.from_url(settings.redis_url, decode_responses=True)
        prefix = settings.streams.file_events
        pattern = re.compile(rf"{re.escape(prefix)}\.simulation\.[A-Za-z0-9_-]+\Z")
        candidates = [
            str(name)
            for name in client.scan_iter(match=f"{prefix}.simulation.*")
            if pattern.fullmatch(str(name))
        ]
        # Prioritize the most recently active runs while bounding total API reads.
        ordered: list[tuple[tuple[int, int], str]] = []
        for stream in candidates:
            latest = client.xrevrange(stream, count=1)
            if latest:
                message_id = str(latest[0][0])
                milliseconds, separator, sequence = message_id.partition("-")
                if separator and milliseconds.isdecimal() and sequence.isdecimal():
                    ordered.append(((int(milliseconds), int(sequence)), stream))
        ordered.sort(reverse=True)
    except Exception as exc:
        logger.warning("simulation file streams could not be listed: %s", exc)
        return [], "Simulation event streams could not be read."

    envelopes: list[EventEnvelope] = []
    errors: list[str] = []
    remaining = limit
    for _latest_id, stream in ordered:
        if remaining <= 0:
            break
        items, error = _read_verified_envelopes(settings, stream, remaining, client=client)
        envelopes.extend(items)
        remaining -= len(items)
        if error:
            errors.append(error)
    return envelopes, "; ".join(dict.fromkeys(errors)) if errors else None


def _matches_file_filter(item: dict[str, object], *, operation: str | None, path_prefix: str | None) -> bool:
    if operation and item.get("event") != operation:
        return False
    if path_prefix and not str(item.get("path") or "").startswith(path_prefix):
        return False
    return True


def _process_name(pid: int | None, cache: dict[int, str | None]) -> str | None:
    if pid is None:
        return None
    if pid in cache:
        return cache[pid]
    try:
        import psutil

        name = str(psutil.Process(pid).name())
    except Exception:
        name = None
    cache[pid] = name
    return name


@router.get("/file-entropy")
def file_entropy(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    event_type: str | None = None,
    path_prefix: str | None = None,
    min_abs_delta: float | None = None,
    session: Session = Depends(get_telemetry_session),
) -> dict[str, object]:
    settings = get_settings()
    storage_error: str | None = None
    stored: list[dict[str, object]] = []
    try:
        rows = list_file_events(
            session,
            limit=200,
            offset=0,
            operation=event_type,
            path_prefix=path_prefix,
        )
        stored = [file_event_dict(row) for row in rows]
    except SQLAlchemyError:
        logger.exception("file entropy history query failed")
        session.rollback()
        storage_error = _STORAGE_FILE

    envelopes, stream_error = _read_verified_envelopes(settings, settings.streams.file_events, 200)
    simulation_envelopes, simulation_error = _read_simulation_file_envelopes(settings, 200)
    envelopes.extend(simulation_envelopes)
    if simulation_error:
        stream_error = f"{stream_error} {simulation_error}" if stream_error else simulation_error
    streamed = []
    for envelope in envelopes:
        item = stream_file_event_dict(envelope)
        if item is not None and _matches_file_filter(item, operation=event_type, path_prefix=path_prefix):
            streamed.append(item)
    items = suppress_repeat_events(attach_entropy_changes(merge_file_events(stored, streamed)))
    if min_abs_delta is not None:
        items = [
            item
            for item in items
            if isinstance(item.get("entropy_delta"), (int, float)) and abs(float(item["entropy_delta"])) >= min_abs_delta
        ]
    notice = None
    detail = None
    available = True
    state = "ok" if items else "empty"
    if storage_error and items:
        state = "stream"
        notice = storage_error + " Showing recent file events from the event stream."
        if stream_error:
            notice = f"{notice} {stream_error}"
    elif storage_error and not items:
        available = False
        state = "storage_error"
        detail = storage_error
        if stream_error:
            detail = f"{storage_error} {stream_error}"
    elif stream_error and (stored or streamed):
        notice = stream_error
    elif not items:
        detail = "No file events are stored yet. Events appear when the filesystem watcher records them."
        if stream_error:
            detail = f"{detail} {stream_error}"
    return {
        "available": available,
        "state": state,
        "detail": detail,
        "notice": notice,
        "items": items[offset : offset + limit],
        "limit": limit,
        "offset": offset,
        "note": "Entropy is a byte-distribution measurement on a 0–8 scale. It is not the incident risk score.",
    }


@router.get("/network/overview")
def network_overview(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    protocol: str | None = None,
    session: Session = Depends(get_telemetry_session),
) -> dict[str, object]:
    settings = get_settings()
    storage_error: str | None = None
    rows = []
    try:
        rows = list_network_observations(session, limit=limit, offset=offset)
        if protocol:
            rows = [row for row in rows if row.protocol == protocol]
    except SQLAlchemyError:
        logger.exception("network history query failed")
        session.rollback()
        storage_error = _STORAGE_NET
        rows = []

    snapshot = collect_connections()
    host_id = settings.monitoring.host_id.strip() or socket.gethostname()
    names: dict[int, str | None] = {}
    live_items: list[dict[str, object]] = []
    seen_ids: dict[str, int] = {}
    if snapshot.available:
        for observed in snapshot.connections:
            if protocol and observed.protocol != protocol:
                continue
            process_name = _process_name(observed.pid, names)
            item = network_event_from_live(observed, host_id=host_id, process_name=process_name)
            base = str(item["id"])
            seen = seen_ids.get(base, 0)
            seen_ids[base] = seen + 1
            if seen:
                item["id"] = f"{base}#{seen}"
            live_items.append(item)

    stored_items = [network_event_dict(row) for row in rows]
    sensor_enabled = bool(settings.monitoring.network.enabled) or os.environ.get("RDP_STANDALONE") == "1"
    live_snapshot_active = sensor_enabled and snapshot.available
    notice = None
    detail = None
    available = True
    if live_snapshot_active:
        items = live_items[:limit]
        state = "live" if items else "empty"
        source = "live psutil snapshot"
        if storage_error and items:
            notice = storage_error + " Showing a live socket snapshot instead."
        elif not items:
            detail = "No inet connections were reported by the operating system."
        elif sensor_enabled:
            notice = "Showing current live socket data; stored observations are historical."
    elif stored_items:
        items = stored_items
        state = "ok"
        source = "historical stored samples"
        if not sensor_enabled:
            notice = "The background network sampler is disabled in configuration. Showing stored observations."
    elif live_items:
        items = live_items[:limit]
        state = "live"
        source = "live psutil snapshot"
        if storage_error:
            notice = storage_error + " Showing a live socket snapshot instead."
        elif not sensor_enabled:
            notice = "The background network sampler is disabled. Showing a live socket snapshot."
        else:
            notice = "No stored network history yet. Showing a live socket snapshot."
    elif storage_error:
        items = []
        available = False
        state = "storage_error"
        source = "unavailable"
        detail = storage_error
        if snapshot.reason:
            detail = f"{storage_error} Socket table: {snapshot.reason}."
    elif not snapshot.available:
        items = []
        available = False
        state = "snapshot_unavailable" if sensor_enabled else "sensor_disabled"
        source = "unavailable"
        detail = snapshot.reason or "The operating system did not provide a socket table."
        if not sensor_enabled:
            detail = "Network sampler is disabled and no stored observations exist. " + detail
    else:
        items = []
        state = "empty"
        source = "live psutil snapshot"
        detail = "No inet connections were reported by the operating system."

    flows = [
        FlowView(
            remote_addr=item["dst_ip"] if isinstance(item["dst_ip"], str) else None,
            remote_port=item["dst_port"] if isinstance(item["dst_port"], int) else None,
            protocol=str(item["protocol"]),
            process_name=item["process_name"] if isinstance(item["process_name"], str) else None,
            pid=item["pid"] if isinstance(item["pid"], int) else None,
            bytes_sent=item["bytes_sent"] if isinstance(item["bytes_sent"], int) else None,
            bytes_recv=item["bytes_recv"] if isinstance(item["bytes_recv"], int) else None,
        )
        for item in items
    ]
    net_cfg = settings.monitoring.network
    findings = evaluate_anomalies(
        flows,
        repeated_endpoint_count=net_cfg.repeated_endpoint_count,
        burst_connection_count=net_cfg.burst_connection_count,
        baseline_count=len(items),
        baseline_min_observations=net_cfg.baseline_min_observations,
        common_ports=set(net_cfg.common_ports),
    )
    endpoints = Counter(
        f"{item['dst_ip']}:{item['dst_port']}"
        for item in items
        if item.get("dst_ip") and isinstance(item.get("dst_port"), int)
    )
    protocols = Counter(str(item["protocol"]) for item in items)
    dns = collect_dns_snapshot()
    return {
        "available": available,
        "state": state,
        "detail": detail,
        "notice": notice,
        "collection": {
            "level": "host-socket",
            "live_or_historical": source,
            "per_connection_bytes": "unavailable",
            "packet_capture": False,
            "dns_available": dns.available,
            "dns_reason": dns.reason,
            "sensor_enabled": sensor_enabled,
            "live_socket_count": len(snapshot.connections) if snapshot.available else None,
            "live_socket_error": None if snapshot.available else snapshot.reason,
            "stored_count": len(stored_items),
            "aggregation": f"latest {limit} observations, offset {offset}",
        },
        "items": items,
        "anomalies": [finding.__dict__ for finding in findings],
        "top_endpoints": [{"endpoint": key, "count": count} for key, count in endpoints.most_common(8)],
        "protocols": dict(protocols),
        "limit": limit,
        "offset": offset,
    }


@router.get("/incidents/{risk_event_id}/forensics")
def incident_forensics(
    risk_event_id: UUID,
    session: Session = Depends(get_telemetry_session),
) -> dict[str, object]:
    payload = assemble_incident(session, risk_event_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="risk event not found")
    return payload
