"""Read-only inet connection telemetry via psutil.

This module never opens connections, sends packets, scans ports, or changes
firewall state. Connections the OS does not fully describe are skipped or
recorded with unset fields rather than guessed values.
"""

from __future__ import annotations

import logging
import socket
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
from typing import Any

import psutil

from engine.bus import RedisStreamBus
from rdp_common.enums import EventKind
from rdp_common.schemas.events import EventEnvelope, NetworkEvent
from rdp_common.settings import AppConfig
from rdp_common.time import utcnow

logger = logging.getLogger(__name__)

PublishHook = Callable[[EventEnvelope], None]

_UNAVAILABLE = (psutil.AccessDenied, psutil.NoSuchProcess, PermissionError, OSError)


@dataclass(frozen=True)
class ConnectionObservation:
    """One inet socket reported by the OS. Missing fields were not provided."""

    protocol: str
    local_addr: str
    local_port: int
    remote_addr: str | None
    remote_port: int | None
    status: str | None
    pid: int | None
    family: str
    observed_at: datetime


@dataclass(frozen=True)
class ConnectionSnapshot:
    available: bool
    connections: tuple[ConnectionObservation, ...]
    reason: str | None = None


def _addr_parts(addr: Any) -> tuple[str | None, int | None]:
    if addr in (None, (), ""):
        return None, None
    ip_raw = getattr(addr, "ip", None)
    port_raw = getattr(addr, "port", None)
    if ip_raw is None and isinstance(addr, (tuple, list)) and len(addr) >= 2:
        ip_raw, port_raw = addr[0], addr[1]
    if ip_raw is None or port_raw is None:
        return None, None
    ip_text = str(ip_raw).split("%", 1)[0]
    if not ip_text:
        return None, None
    try:
        parsed = ip_address(ip_text)
    except ValueError:
        return None, None
    try:
        port = int(port_raw)
    except (TypeError, ValueError):
        return None, None
    if port < 0 or port > 65535:
        return None, None
    return str(parsed), port


def _protocol(conn: Any) -> str | None:
    sock_type = getattr(conn, "type", None)
    if sock_type in (socket.SOCK_STREAM, int(socket.SOCK_STREAM)):
        return "tcp"
    if sock_type in (socket.SOCK_DGRAM, int(socket.SOCK_DGRAM)):
        return "udp"
    return None


def _family(conn: Any) -> str | None:
    family = getattr(conn, "family", None)
    if family in (socket.AF_INET, int(socket.AF_INET)):
        return "inet"
    if family in (socket.AF_INET6, int(socket.AF_INET6)):
        return "inet6"
    return None


def _status(conn: Any) -> str | None:
    raw = getattr(conn, "status", None)
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text.upper() == "NONE":
        return None
    return text


def _pid(conn: Any) -> int | None:
    raw = getattr(conn, "pid", None)
    if raw is None:
        return None
    try:
        pid = int(raw)
    except (TypeError, ValueError):
        return None
    if pid < 0:
        return None
    return pid


def parse_connection(conn: Any) -> ConnectionObservation | None:
    """Map a psutil connection object to an observation, or None if required fields are missing."""

    protocol = _protocol(conn)
    family = _family(conn)
    local_addr, local_port = _addr_parts(getattr(conn, "laddr", None))
    if protocol is None or family is None or local_addr is None or local_port is None:
        return None
    remote_addr, remote_port = _addr_parts(getattr(conn, "raddr", None))
    if (remote_addr is None) != (remote_port is None):
        remote_addr, remote_port = None, None
    return ConnectionObservation(
        protocol=protocol,
        local_addr=local_addr,
        local_port=local_port,
        remote_addr=remote_addr,
        remote_port=remote_port,
        status=_status(conn),
        pid=_pid(conn),
        family=family,
        observed_at=utcnow(),
    )


def collect_connections() -> ConnectionSnapshot:
    """Read current inet sockets. Does not create or terminate connections."""

    try:
        raw = psutil.net_connections(kind="inet")
    except _UNAVAILABLE as exc:
        return ConnectionSnapshot(available=False, connections=(), reason=str(exc) or exc.__class__.__name__)
    except psutil.Error as exc:
        return ConnectionSnapshot(available=False, connections=(), reason=str(exc) or exc.__class__.__name__)

    observations: list[ConnectionObservation] = []
    for conn in raw:
        parsed = parse_connection(conn)
        if parsed is not None:
            observations.append(parsed)
    return ConnectionSnapshot(available=True, connections=tuple(observations), reason=None)


def build_network_envelope(
    observed: ConnectionObservation,
    *,
    host_id: str,
    origin: str | None = None,
    simulation_run_id: str | None = None,
) -> EventEnvelope:
    payload = NetworkEvent(
        protocol=observed.protocol,  # type: ignore[arg-type]
        direction=None,
        local_addr=observed.local_addr,
        local_port=observed.local_port,
        remote_addr=observed.remote_addr,
        remote_port=observed.remote_port,
        status=observed.status,
        pid=observed.pid,
        process_guid=None,
        bytes_sent=None,
        bytes_recv=None,
    )
    return EventEnvelope(
        timestamp=observed.observed_at,
        host_id=host_id,
        process_guid=None,
        kind=EventKind.NETWORK,
        payload=payload,
        origin=origin,
        simulation_run_id=simulation_run_id,
    )


class NetworkConnectionSampler:
    """Sample live inet sockets and publish NetworkEvent envelopes. Read-only."""

    def __init__(
        self,
        *,
        host_id: str,
        bus: RedisStreamBus | None = None,
        on_envelope: PublishHook | None = None,
        origin: str | None = None,
        simulation_run_id: str | None = None,
    ) -> None:
        if not host_id:
            raise ValueError("host_id must be a non-empty string")
        self._host_id = host_id
        self._bus = bus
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
    ) -> NetworkConnectionSampler:
        host_id = config.monitoring.host_id.strip() or socket.gethostname()
        return cls(host_id=host_id, bus=bus, on_envelope=on_envelope)

    @property
    def host_id(self) -> str:
        return self._host_id

    def emit(self, observed: ConnectionObservation) -> EventEnvelope:
        envelope = build_network_envelope(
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

    def sample_all(self) -> list[EventEnvelope]:
        snapshot = collect_connections()
        if not snapshot.available:
            logger.warning("network connection table unavailable: %s", snapshot.reason)
            return []
        return [self.emit(item) for item in snapshot.connections]

    def sample_matching(self, predicate) -> tuple[ConnectionSnapshot, list[EventEnvelope]]:
        """Publish only connections the predicate accepts. Does not invent sockets."""

        snapshot = collect_connections()
        if not snapshot.available:
            logger.warning("network connection table unavailable: %s", snapshot.reason)
            return snapshot, []
        return snapshot, [self.emit(item) for item in snapshot.connections if predicate(item)]
