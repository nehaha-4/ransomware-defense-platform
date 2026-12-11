from __future__ import annotations

from pathlib import Path
import logging
from typing import Any

import redis

from services.api.app.standalone import is_standalone, live_host_events, live_network_events, stored_file_events
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from engine.bus import EnvelopeCodec
from rdp_common.crypto import verify_envelope
from rdp_common.schemas.events import EventEnvelope
from services.api.app.settings import get_settings

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api")


class StreamItemFile(BaseModel):
    filename: str | None = None
    path: str | None = None
    event: str | None = None
    entropy: float | None = None
    size: int | None = None
    timestamp: str | None = None
    risk: Any = None
    action: Any = None


class StreamItemNetwork(BaseModel):
    src_ip: str | None = None
    dst_ip: str | None = None
    port: int | None = None
    protocol: str | None = None
    bytes_sent: int | None = None
    bytes_recv: int | None = None
    status: str | None = None
    threat_score: Any = None
    classification: Any = None
    timestamp: str | None = None


class StreamItemHost(BaseModel):
    id: str
    pid: int | None = None
    process_guid: str | None = None
    name: str | None = None
    image_path: str | None = None
    parent_pid: int | None = None
    parent_guid: str | None = None
    cpu_percent: float | None = None
    memory_bytes: int | None = None
    file_handles: int | None = None
    create_time: str | None = None
    timestamp: str | None = None


class StreamResponse(BaseModel):
    available: bool
    items: list[Any]


def _make_redis_client(url: str) -> redis.Redis:
    return redis.Redis.from_url(url, decode_responses=True)


def _is_protected_path(path: str, protected: list[str]) -> bool:
    try:
        p = Path(path).resolve()
    except Exception:
        return False
    for pref in protected:
        try:
            if str(p).startswith(str(Path(pref))):
                return True
        except Exception:
            continue
    return False


@router.get("/file-events", response_model=StreamResponse)
def file_events(limit: int = Query(50, ge=1, le=200)) -> StreamResponse:
    if is_standalone():
        return StreamResponse(available=True, items=stored_file_events(limit))
    settings = get_settings()
    codec = EnvelopeCodec()
    try:
        client = _make_redis_client(settings.redis_url)
    except Exception as exc:
        logger.warning("Redis client init failed: %s", exc)
        return StreamResponse(available=False, items=[])

    stream = settings.streams.file_events
    try:
        raw = client.xrevrange(stream, count=limit)
    except Exception as exc:
        logger.warning("Redis xrevrange failed for %s: %s", stream, exc)
        return StreamResponse(available=False, items=[])

    items: list[StreamItemFile] = []
    for message_id, fields in raw:
        try:
            envelope: EventEnvelope = codec.decode(fields)
        except Exception as exc:
            logger.warning("Failed to decode envelope id=%s: %s", message_id, exc)
            continue
        try:
            if not verify_envelope(envelope, settings.hmac_secret):
                logger.warning("HMAC verification failed for id=%s", message_id)
                continue
        except Exception as exc:
            logger.warning("HMAC verification error for id=%s: %s", message_id, exc)
            continue

        # only include file-kind envelopes
        if envelope.kind.value != "file":
            continue

        payload = envelope.payload
        path = getattr(payload, "path", None)
        filename = None
        if path:
            try:
                filename = Path(path).name
            except Exception:
                filename = None

        sanitized_path = None
        protected = settings.response.protected_paths if getattr(settings, "response", None) else []
        if path is not None and not _is_protected_path(path, protected):
            sanitized_path = path

        item = StreamItemFile(
            filename=filename,
            path=sanitized_path,
            event=getattr(payload, "operation", None).value if getattr(payload, "operation", None) else None,
            entropy=getattr(payload, "entropy", None),
            size=getattr(payload, "size_bytes", None),
            timestamp=envelope.timestamp.isoformat() if envelope.timestamp else None,
            risk=None,
            action=None,
        )
        items.append(item)

    return StreamResponse(available=True, items=items)


@router.get("/network-events", response_model=StreamResponse)
def network_events(limit: int = Query(50, ge=1, le=200)) -> StreamResponse:
    if is_standalone():
        return StreamResponse(available=True, items=live_network_events(limit))
    settings = get_settings()
    codec = EnvelopeCodec()
    try:
        client = _make_redis_client(settings.redis_url)
    except Exception as exc:
        logger.warning("Redis client init failed: %s", exc)
        return StreamResponse(available=False, items=[])

    stream = settings.streams.net_events
    try:
        raw = client.xrevrange(stream, count=limit)
    except Exception as exc:
        logger.warning("Redis xrevrange failed for %s: %s", stream, exc)
        return StreamResponse(available=False, items=[])

    items: list[StreamItemNetwork] = []
    for message_id, fields in raw:
        try:
            envelope: EventEnvelope = codec.decode(fields)
        except Exception as exc:
            logger.warning("Failed to decode envelope id=%s: %s", message_id, exc)
            continue
        try:
            if not verify_envelope(envelope, settings.hmac_secret):
                logger.warning("HMAC verification failed for id=%s", message_id)
                continue
        except Exception as exc:
            logger.warning("HMAC verification error for id=%s: %s", message_id, exc)
            continue

        if envelope.kind.value != "network":
            continue

        payload = envelope.payload
        item = StreamItemNetwork(
            src_ip=str(getattr(payload, "local_addr", None)) if getattr(payload, "local_addr", None) else None,
            dst_ip=str(getattr(payload, "remote_addr", None)) if getattr(payload, "remote_addr", None) else None,
            port=getattr(payload, "remote_port", None),
            protocol=getattr(payload, "protocol", None),
            bytes_sent=getattr(payload, "bytes_sent", None),
            bytes_recv=getattr(payload, "bytes_recv", None),
            status=getattr(payload, "status", None),
            threat_score=None,
            classification=None,
            timestamp=envelope.timestamp.isoformat() if envelope.timestamp else None,
        )
        items.append(item)

    return StreamResponse(available=True, items=items)


@router.get("/host-events", response_model=StreamResponse)
def host_events(limit: int = Query(50, ge=1, le=200)) -> StreamResponse:
    if is_standalone():
        return StreamResponse(available=True, items=live_host_events(limit))
    settings = get_settings()
    codec = EnvelopeCodec()
    try:
        client = _make_redis_client(settings.redis_url)
    except Exception as exc:
        logger.warning("Redis client init failed: %s", exc)
        return StreamResponse(available=False, items=[])

    stream = settings.streams.host_events
    try:
        raw = client.xrevrange(stream, count=limit)
    except Exception as exc:
        logger.warning("Redis xrevrange failed for %s: %s", stream, exc)
        return StreamResponse(available=False, items=[])

    items: list[StreamItemHost] = []
    for message_id, fields in raw:
        try:
            envelope: EventEnvelope = codec.decode(fields)
        except Exception as exc:
            logger.warning("Failed to decode envelope id=%s: %s", message_id, exc)
            continue
        try:
            if not verify_envelope(envelope, settings.hmac_secret):
                logger.warning("HMAC verification failed for id=%s", message_id)
                continue
        except Exception as exc:
            logger.warning("HMAC verification error for id=%s: %s", message_id, exc)
            continue

        if envelope.kind.value != "host":
            continue

        payload = envelope.payload
        create_time = getattr(payload, "create_time", None)
        items.append(StreamItemHost(
            id=str(envelope.event_id),
            pid=getattr(payload, "pid", None),
            process_guid=getattr(payload, "process_guid", None),
            name=getattr(payload, "name", None),
            image_path=getattr(payload, "image_path", None),
            parent_pid=getattr(payload, "parent_pid", None),
            parent_guid=getattr(payload, "parent_guid", None),
            cpu_percent=getattr(payload, "cpu_percent", None),
            memory_bytes=getattr(payload, "memory_bytes", None),
            file_handles=getattr(payload, "file_handles", None),
            create_time=create_time.isoformat() if create_time else None,
            timestamp=envelope.timestamp.isoformat() if envelope.timestamp else None,
        ))

    return StreamResponse(available=True, items=items)
