"""Loopback-only controls and bounded metadata APIs for optional packet capture."""

from __future__ import annotations

import ipaddress
import socket
from threading import Lock

import os

import redis
from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import BaseModel, Field, field_validator

from engine.bus import RedisStreamBus
from engine.monitoring.net.packet_capture import PacketCaptureError, PacketCaptureManager
from services.api.app.settings import get_settings

router = APIRouter(prefix="/api/network/packet-capture", tags=["network"])

_manager: PacketCaptureManager | None = None
_manager_lock = Lock()
PACKET_STREAM_MAXLEN = 20_000


def get_packet_capture_manager() -> PacketCaptureManager:
    global _manager
    with _manager_lock:
        if _manager is None:
            settings = get_settings()
            config = settings.monitoring.network
            client = (
                redis.Redis.from_url(
                    settings.redis_url,
                    decode_responses=True,
                    socket_timeout=1,
                    socket_connect_timeout=1,
                )
                if settings.hmac_secret and os.environ.get("RDP_STANDALONE") != "1"
                else None
            )
            bus = RedisStreamBus.from_config(settings, client=client) if client is not None else None
            publisher = (
                (lambda envelope: bus.publish(envelope, maxlen=PACKET_STREAM_MAXLEN))
                if bus is not None
                else None
            )
            _manager = PacketCaptureManager(
                enabled=config.packet_capture_enabled,
                packet_rate_threshold=config.packet_rate_threshold,
                port_sweep_threshold=config.port_sweep_threshold,
                window_seconds=config.packet_window_seconds,
                publisher=publisher,
                host_id=settings.monitoring.host_id.strip() or socket.gethostname(),
                on_finding=_standalone_finding if os.environ.get("RDP_STANDALONE") == "1" else None,
            )
        return _manager


def _standalone_finding(finding) -> None:
    from services.api.app.live_monitor import LIVE

    LIVE.packet_finding(finding)


def shutdown_packet_capture() -> None:
    with _manager_lock:
        manager = _manager
    if manager is not None:
        manager.stop()


def _require_loopback_operator(request: Request) -> None:
    client = request.client
    if client is None:
        raise HTTPException(status_code=403, detail="Packet capture controls are restricted to local clients.")
    try:
        address = ipaddress.ip_address(client.host.split("%", 1)[0])
    except ValueError:
        raise HTTPException(status_code=403, detail="Packet capture controls are restricted to local clients.")
    if not address.is_loopback:
        raise HTTPException(status_code=403, detail="Packet capture controls are restricted to local clients.")


class CaptureStartRequest(BaseModel):
    interface: str = Field(min_length=1, max_length=255)

    @field_validator("interface")
    @classmethod
    def _trim_interface(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("interface must not be blank")
        return value


@router.get("/status")
def capture_status(request: Request) -> dict[str, object]:
    _require_loopback_operator(request)
    manager = get_packet_capture_manager()
    return {
        **manager.status(),
        "capture_enabled": manager.enabled,
        "payload_capture": False,
    }


@router.get("/interfaces")
def capture_interfaces(request: Request) -> dict[str, object]:
    _require_loopback_operator(request)
    manager = get_packet_capture_manager()
    return {**manager.interfaces(), "capture_enabled": manager.enabled}


@router.post("/start")
def start_capture(body: CaptureStartRequest, request: Request) -> dict[str, object]:
    _require_loopback_operator(request)
    manager = get_packet_capture_manager()
    try:
        return manager.start(body.interface)
    except PacketCaptureError as exc:
        status_code = 409 if exc.status == "Running" else 503
        raise HTTPException(status_code=status_code, detail={"status": exc.status, "message": str(exc)}) from exc


@router.post("/stop")
def stop_capture(request: Request) -> dict[str, object]:
    _require_loopback_operator(request)
    try:
        return get_packet_capture_manager().stop()
    except PacketCaptureError as exc:
        raise HTTPException(status_code=503, detail={"status": exc.status, "message": str(exc)}) from exc


@router.get("/packets")
def capture_packets(
    request: Request,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict[str, object]:
    _require_loopback_operator(request)
    manager = get_packet_capture_manager()
    items = manager.packets(limit=limit, offset=offset)
    status = manager.status()
    return {
        "available": status["state"] in {"running", "starting"} or bool(items),
        "state": status["state"],
        "status": status["status"],
        "last_update": items[0]["timestamp"] if items else status["last_packet_at"],
        "total_packets_received": status["packets_received"],
        "items": items,
        "limit": limit,
        "offset": offset,
        "retention_limit": 500,
    }


@router.get("/findings")
def capture_findings(
    request: Request,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> dict[str, object]:
    _require_loopback_operator(request)
    manager = get_packet_capture_manager()
    items = manager.findings(limit=limit, offset=offset)
    return {"available": bool(items), "items": items, "limit": limit, "offset": offset}
