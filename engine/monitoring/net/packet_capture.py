"""Opt-in, payload-free packet capture and bounded metadata analysis."""

from __future__ import annotations

import ctypes
import importlib.util
import logging
import os
import platform
import queue
import socket
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from ipaddress import ip_address
from typing import Callable

import psutil

from engine.monitoring.net.conn_tracker import ConnectionSnapshot, collect_connections
from rdp_common.enums import EventKind
from rdp_common.schemas.events import EventEnvelope, PacketEvent

logger = logging.getLogger(__name__)

PACKET_RETENTION = 500
FINDING_RETENTION = 100
PACKET_LIMIT = 200
PACKET_ID_RETENTION = 2000
PUBLISH_QUEUE_SIZE = 1000
_VLAN_TYPES = {0x8100, 0x88A8, 0x9100}
_IP_PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}
_TCP_FLAG_NAMES = (
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
)


class PacketParseError(ValueError):
    """The captured frame did not contain enough bytes for a safe parse."""


@dataclass(frozen=True)
class PacketMetadata:
    id: str
    timestamp: str
    interface: str
    source_ip: str | None
    destination_ip: str | None
    source_port: int | None
    destination_port: int | None
    protocol: str
    packet_length: int
    tcp_flags: str | None
    network_protocol: str = "unknown"
    transport_protocol: str | None = None
    packet_summary: str = ""
    dns_query: str | None = None
    dns_query_type: str | None = None
    tls_record_version: str | None = None
    direction: str | None = None
    pid: int | None = None
    process_name: str | None = None
    process_attribution: str = "unknown"


@dataclass(frozen=True)
class PacketFinding:
    id: str
    timestamp: str
    severity: str
    rule_id: str
    explanation: str
    evidence: str
    source_ip: str | None
    destination_ip: str | None
    destination_port: int | None
    protocol: str
    observed_count: int
    window_seconds: int
    risk_score: int
    recommended_response: str
    response_status: str
    related_packet_ids: list[str]


def _read_u16(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise PacketParseError("truncated packet header")
    return int.from_bytes(data[offset : offset + 2], "big")


def _parse_transport(
    frame: bytes,
    offset: int,
    protocol_number: int,
    packet_end: int,
) -> tuple[str, int | None, int | None, str | None, int, int, str | None]:
    protocol = _IP_PROTOCOLS.get(protocol_number, f"IP:{protocol_number}")
    if protocol_number == 6:
        if offset + 20 > packet_end:
            raise PacketParseError("truncated TCP header")
        source_port, destination_port = _read_u16(frame, offset), _read_u16(frame, offset + 2)
        header_length = (frame[offset + 12] >> 4) * 4
        if header_length < 20 or offset + header_length > packet_end:
            raise PacketParseError("invalid or truncated TCP header length")
        flags_byte = frame[offset + 13]
        flags = ",".join(name for bit, name in _TCP_FLAG_NAMES if flags_byte & bit) or "NONE"
        return protocol, source_port, destination_port, flags, offset + header_length, packet_end, None
    if protocol_number == 17:
        if offset + 8 > packet_end:
            raise PacketParseError("truncated UDP header")
        udp_length = _read_u16(frame, offset + 4)
        if udp_length < 8 or offset + udp_length > packet_end:
            raise PacketParseError("invalid or truncated UDP length")
        return (
            protocol,
            _read_u16(frame, offset),
            _read_u16(frame, offset + 2),
            None,
            offset + 8,
            offset + udp_length,
            None,
        )
    if protocol_number in {1, 58}:
        if offset + 8 > packet_end:
            raise PacketParseError("truncated ICMP header")
        kind, code = frame[offset], frame[offset + 1]
        label = "ICMPv6" if protocol_number == 58 else "ICMP"
        return label, None, None, None, offset + 8, packet_end, f"{label} type {kind} code {code}"
    return protocol, None, None, None, offset, packet_end, None


_DNS_QUERY_TYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
}


def _decode_dns_name(message: bytes, offset: int) -> tuple[str, int] | None:
    labels: list[str] = []
    cursor = offset
    consumed = offset
    jumped = False
    visited: set[int] = set()
    for _ in range(128):
        if cursor >= len(message):
            return None
        size = message[cursor]
        if size == 0:
            if not jumped:
                consumed = cursor + 1
            return ".".join(labels), consumed
        if size & 0xC0 == 0xC0:
            if cursor + 1 >= len(message):
                return None
            pointer = ((size & 0x3F) << 8) | message[cursor + 1]
            if pointer >= len(message) or pointer in visited:
                return None
            visited.add(pointer)
            if not jumped:
                consumed = cursor + 2
            cursor = pointer
            jumped = True
            continue
        if size & 0xC0 or size > 63 or cursor + 1 + size > len(message):
            return None
        try:
            label = message[cursor + 1 : cursor + 1 + size].decode("ascii")
        except UnicodeDecodeError:
            return None
        if not label or any(ord(char) < 33 or ord(char) > 126 for char in label):
            return None
        labels.append(label)
        cursor += size + 1
        if not jumped:
            consumed = cursor
    return None


def _parse_dns_query(data: bytes, *, tcp: bool = False) -> tuple[str, str] | None:
    if tcp:
        if len(data) < 2:
            return None
        message_length = _read_u16(data, 0)
        if message_length < 12 or message_length > len(data) - 2:
            return None
        data = data[2 : 2 + message_length]
    if len(data) < 12:
        return None
    flags = _read_u16(data, 2)
    if flags & 0x8000 or _read_u16(data, 4) < 1:
        return None
    decoded = _decode_dns_name(data, 12)
    if decoded is None:
        return None
    name, end = decoded
    if end + 4 > len(data):
        return None
    query_type = _read_u16(data, end)
    query_class = _read_u16(data, end + 2)
    if query_class != 1 or not name:
        return None
    return name, _DNS_QUERY_TYPES.get(query_type, f"TYPE{query_type}")


def _tls_record_version(data: bytes) -> str | None:
    if len(data) < 5 or data[0] not in {20, 21, 22, 23}:
        return None
    version = _read_u16(data, 1)
    record_length = _read_u16(data, 3)
    if version not in {0x0301, 0x0302, 0x0303, 0x0304} or not 1 <= record_length <= 18432:
        return None
    return f"0x{version:04x}"


def parse_ethernet_frame(
    frame: bytes,
    *,
    interface: str,
    timestamp: datetime | None = None,
) -> PacketMetadata:
    """Extract Ethernet/IP/transport headers. The frame and payload are never retained."""

    if len(frame) < 14:
        raise PacketParseError("truncated Ethernet header")
    captured_at = timestamp or datetime.now(timezone.utc)
    if captured_at.tzinfo is None or captured_at.utcoffset() is None:
        raise ValueError("packet timestamp must be timezone-aware")
    ethertype = _read_u16(frame, 12)
    offset = 14
    while ethertype in _VLAN_TYPES:
        if offset + 4 > len(frame):
            raise PacketParseError("truncated VLAN header")
        ethertype = _read_u16(frame, offset + 2)
        offset += 4

    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    tcp_flags: str | None = None
    protocol = f"Ethernet:0x{ethertype:04x}"
    network_protocol = "Ethernet"
    transport_protocol: str | None = None
    payload_offset = offset
    packet_end = len(frame)
    payload_end = len(frame)
    control_summary: str | None = None
    fragmented = False

    if ethertype == 0x0800:
        if offset + 20 > len(frame) or frame[offset] >> 4 != 4:
            raise PacketParseError("invalid or truncated IPv4 header")
        header_length = (frame[offset] & 0x0F) * 4
        total_length = _read_u16(frame, offset + 2)
        if header_length < 20 or total_length < header_length or offset + total_length > len(frame):
            raise PacketParseError("invalid IPv4 header length")
        packet_end = offset + total_length
        network_protocol = "IPv4"
        source_ip = str(ip_address(frame[offset + 12 : offset + 16]))
        destination_ip = str(ip_address(frame[offset + 16 : offset + 20]))
        protocol_number = frame[offset + 9]
        transport_protocol = _IP_PROTOCOLS.get(protocol_number, f"IP:{protocol_number}")
        fragmented = bool(_read_u16(frame, offset + 6) & 0x1FFF)
        if fragmented:
            protocol = transport_protocol
        else:
            (
                protocol,
                source_port,
                destination_port,
                tcp_flags,
                payload_offset,
                payload_end,
                control_summary,
            ) = _parse_transport(
                frame, offset + header_length, protocol_number, packet_end
            )
    elif ethertype == 0x86DD:
        if offset + 40 > len(frame) or frame[offset] >> 4 != 6:
            raise PacketParseError("invalid or truncated IPv6 header")
        payload_length = _read_u16(frame, offset + 4)
        packet_end = offset + 40 + payload_length
        if packet_end > len(frame):
            raise PacketParseError("truncated IPv6 payload")
        network_protocol = "IPv6"
        source_ip = str(ip_address(frame[offset + 8 : offset + 24]))
        destination_ip = str(ip_address(frame[offset + 24 : offset + 40]))
        next_header = frame[offset + 6]
        transport_offset = offset + 40
        fragmented = False
        # Walk the common IPv6 extension headers without interpreting payloads.
        while next_header in {0, 43, 44, 51, 60}:
            if transport_offset + 2 > packet_end:
                raise PacketParseError("truncated IPv6 extension header")
            current = next_header
            next_header = frame[transport_offset]
            if current == 44:
                extension_length = 8
                fragmented = bool(_read_u16(frame, transport_offset + 2) & 0xFFF8)
            elif current == 51:
                extension_length = (frame[transport_offset + 1] + 2) * 4
            else:
                extension_length = (frame[transport_offset + 1] + 1) * 8
            if extension_length < 8 or transport_offset + extension_length > packet_end:
                raise PacketParseError("invalid IPv6 extension header length")
            transport_offset += extension_length
        transport_protocol = _IP_PROTOCOLS.get(next_header, f"IP:{next_header}")
        if fragmented:
            protocol = transport_protocol
        else:
            (
                protocol,
                source_port,
                destination_port,
                tcp_flags,
                payload_offset,
                payload_end,
                control_summary,
            ) = _parse_transport(
                frame, transport_offset, next_header, packet_end
            )
    elif ethertype == 0x0806:
        protocol = "ARP"
        network_protocol = "ARP"
        # Ethernet/IPv4 ARP only. Other ARP address formats stay unknown.
        if offset + 28 <= len(frame) and frame[offset + 4] == 6 and frame[offset + 5] == 4:
            source_ip = str(ip_address(frame[offset + 14 : offset + 18]))
            destination_ip = str(ip_address(frame[offset + 24 : offset + 28]))

    dns_query = None
    dns_query_type = None
    if transport_protocol in {"TCP", "UDP"} and (source_port == 53 or destination_port == 53):
        query = _parse_dns_query(frame[payload_offset:payload_end], tcp=transport_protocol == "TCP")
        if query is not None:
            dns_query, dns_query_type = query
    tls_version = None
    if transport_protocol == "TCP":
        tls_version = _tls_record_version(frame[payload_offset:payload_end])
    if source_ip and destination_ip:
        endpoints = f"{source_ip}"
        if source_port is not None:
            endpoints += f":{source_port}"
        endpoints += f" -> {destination_ip}"
        if destination_port is not None:
            endpoints += f":{destination_port}"
        summary_parts = [protocol, endpoints]
    else:
        summary_parts = [protocol, f"{len(frame)} bytes"]
    if tcp_flags:
        summary_parts.append(tcp_flags)
    if control_summary:
        summary_parts.append(control_summary)
    if dns_query:
        summary_parts.append(f"DNS query {dns_query} {dns_query_type}")
    if tls_version:
        summary_parts.append(f"TLS record {tls_version}")

    packet_id = uuid.uuid4()
    return PacketMetadata(
        id=str(packet_id),
        timestamp=captured_at.astimezone(timezone.utc).isoformat(),
        interface=interface,
        source_ip=source_ip,
        destination_ip=destination_ip,
        source_port=source_port,
        destination_port=destination_port,
        protocol=protocol,
        packet_length=len(frame),
        tcp_flags=tcp_flags,
        network_protocol=network_protocol,
        transport_protocol=transport_protocol,
        packet_summary=" | ".join(summary_parts),
        dns_query=dns_query,
        dns_query_type=dns_query_type,
        tls_record_version=tls_version,
    )


def evaluate_packet_rules(
    packets: list[PacketMetadata],
    *,
    now: datetime | None = None,
    window_seconds: int = 10,
    packet_rate_threshold: int = 1000,
    port_sweep_threshold: int = 20,
    packet_count_override: int | None = None,
) -> list[PacketFinding]:
    """Evaluate bounded recent metadata. Signals are anomalies, not malicious verdicts."""

    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    recent = [
        item
        for item in packets
        if 0 <= (current - datetime.fromisoformat(item.timestamp)).total_seconds() <= window_seconds
    ]
    findings: list[PacketFinding] = []
    observed_packets = packet_count_override if packet_count_override is not None else len(recent)
    if observed_packets >= packet_rate_threshold:
        bucket = int(current.timestamp()) // window_seconds
        finding_id = uuid.uuid5(uuid.NAMESPACE_URL, f"packet-rate|{bucket}|{window_seconds}")
        findings.append(
            PacketFinding(
                id=str(finding_id),
                timestamp=current.isoformat(),
                severity="medium",
                rule_id="NET-PACKET-RATE-01",
                explanation="The observed packet rate is above the configured threshold. This may reflect normal high-volume use.",
                evidence=f"{observed_packets} captured packets in the latest {window_seconds} seconds; threshold={packet_rate_threshold}.",
                source_ip=None,
                destination_ip=None,
                destination_port=None,
                protocol="multiple",
                observed_count=observed_packets,
                window_seconds=window_seconds,
                risk_score=35,
                recommended_response="Review packet metadata and compare with expected host activity.",
                response_status="Recommended; no action executed",
                related_packet_ids=[item.id for item in recent[-PACKET_LIMIT:]],
            )
        )

    by_source: dict[tuple[str, str], list[PacketMetadata]] = {}
    for item in recent:
        if item.protocol == "TCP" and item.source_ip and item.destination_ip and item.destination_port is not None:
            by_source.setdefault((item.source_ip, item.destination_ip), []).append(item)
    for (source, destination), group in by_source.items():
        ports = {item.destination_port for item in group}
        if len(ports) < port_sweep_threshold:
            continue
        bucket = int(current.timestamp()) // window_seconds
        finding_id = uuid.uuid5(
            uuid.NAMESPACE_URL,
            f"port-fanout|{source}|{destination}|{bucket}|{window_seconds}",
        )
        findings.append(
            PacketFinding(
                id=str(finding_id),
                timestamp=current.isoformat(),
                severity="medium",
                rule_id="NET-PORT-FANOUT-01",
                explanation=f"Traffic from {source} contacted many TCP destination ports on {destination}. This can occur during legitimate diagnostics.",
                evidence=f"{len(ports)} distinct destination ports in {window_seconds} seconds; threshold={port_sweep_threshold}.",
                source_ip=source,
                destination_ip=destination,
                destination_port=None,
                protocol="TCP",
                observed_count=len(group),
                window_seconds=window_seconds,
                risk_score=40,
                recommended_response="Review the source host and expected application behavior.",
                response_status="Recommended; no action executed",
                related_packet_ids=[item.id for item in group[-PACKET_LIMIT:]],
            )
        )
    return findings


def _windows_npcap_installed() -> bool:
    if platform.system() != "Windows":
        return True
    candidates = (
        r"C:\Windows\System32\Npcap\Npcap.sys",
        r"C:\Windows\System32\drivers\npcap.sys",
        r"C:\Windows\System32\drivers\npf.sys",
    )
    if any(os.path.isfile(path) for path in candidates):
        return True
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\npcap"):
            return True
    except (ImportError, OSError):
        return False


def is_elevated() -> bool:
    if platform.system() == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    get_euid = getattr(os, "geteuid", None)
    return bool(get_euid and get_euid() == 0)


def _scapy_interfaces() -> list[str]:
    from scapy.all import get_if_list

    return [str(item) for item in get_if_list()]


def _internet_address() -> str | None:
    """This PC's own address on the network it uses for the internet. Connecting a UDP socket sends nothing."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("192.0.2.1", 9))  # documentation address: only asks the system which route it would take
            return str(probe.getsockname()[0])
    except OSError:
        return None


def _scapy_interface_details() -> tuple[dict[str, str], str | None]:
    from scapy.all import conf

    labels: dict[str, str] = {}
    own_address = _internet_address()
    in_use: str | None = None
    for iface in conf.ifaces.values():
        name = str(getattr(iface, "network_name", "") or "")
        if not name:
            continue
        description = str(getattr(iface, "description", "") or getattr(iface, "name", "") or name)
        addresses = [
            str(address)
            for family_addresses in getattr(iface, "ips", {}).values()
            for address in family_addresses
        ]
        labels[name] = f"{description} ({', '.join(addresses)})" if addresses else description
        if own_address and own_address in addresses:
            in_use = name
    if in_use:
        return labels, in_use
    try:
        default_interface = str(conf.route.route("0.0.0.0")[0])
    except (AttributeError, IndexError, OSError, TypeError, ValueError):
        default_interface = None
    if default_interface not in labels:
        default_interface = None
    return labels, default_interface


def _scapy_sniff(
    interface: str,
    on_packet: Callable[[object], None],
    stop: threading.Event,
    ready: threading.Event,
) -> None:
    from scapy.all import conf, sniff

    listener = conf.L2listen(iface=interface, promisc=False)
    try:
        while not stop.is_set():
            sniff(opened_socket=listener, store=False, timeout=1, prn=on_packet)
            ready.set()
    finally:
        listener.close()


def _lookup_process_name(pid: int) -> str | None:
    try:
        return str(psutil.Process(pid).name())
    except (psutil.Error, OSError):
        return None


def correlate_packet_process(
    packet: PacketMetadata,
    snapshot: ConnectionSnapshot,
    *,
    process_name_provider: Callable[[int], str | None] = _lookup_process_name,
    max_age_seconds: float = 15.0,
) -> PacketMetadata:
    """Attribute only a unique, recent, endpoint-and-protocol socket match."""

    if (
        not snapshot.available
        or packet.transport_protocol not in {"TCP", "UDP"}
        or packet.source_ip is None
        or packet.destination_ip is None
        or packet.source_port is None
        or packet.destination_port is None
    ):
        return replace(packet, process_attribution="unknown")

    packet_time = datetime.fromisoformat(packet.timestamp)
    matches: set[tuple[int | None, str]] = set()
    for connection in snapshot.connections:
        if connection.protocol.lower() != packet.transport_protocol.lower():
            continue
        age = abs((packet_time - connection.observed_at).total_seconds())
        if age > max_age_seconds:
            continue
        local_ip = connection.local_addr.split("%", 1)[0]
        remote_ip = (connection.remote_addr or "").split("%", 1)[0]
        local_wildcard = ip_address(local_ip).is_unspecified
        if (
            connection.local_port == packet.source_port
            and remote_ip == packet.destination_ip
            and connection.remote_port == packet.destination_port
            and (local_ip == packet.source_ip or local_wildcard)
        ):
            matches.add((connection.pid, "outbound"))
        elif (
            connection.local_port == packet.destination_port
            and remote_ip == packet.source_ip
            and connection.remote_port == packet.source_port
            and (local_ip == packet.destination_ip or local_wildcard)
        ):
            matches.add((connection.pid, "inbound"))

    if len(matches) != 1:
        return replace(packet, process_attribution="uncertain" if matches else "unknown")
    pid, direction = next(iter(matches))
    if pid is None:
        return replace(packet, direction=direction, process_attribution="unknown")
    try:
        process_name = process_name_provider(pid)
    except (psutil.Error, OSError, RuntimeError, ValueError):
        logger.info("process name lookup failed for packet-correlated pid %s", pid, exc_info=True)
        process_name = None
    return replace(
        packet,
        direction=direction,
        pid=pid,
        process_name=process_name,
        process_attribution="matched",
    )


class PacketCaptureError(RuntimeError):
    def __init__(self, status: str, message: str):
        super().__init__(message)
        self.status = status


class PacketCaptureManager:
    """Single-interface capture manager. Captured bytes are parsed and discarded."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        packet_rate_threshold: int = 1000,
        port_sweep_threshold: int = 20,
        window_seconds: int = 10,
        interface_provider: Callable[[], list[str]] = _scapy_interfaces,
        interface_details_provider: Callable[[], tuple[dict[str, str], str | None]] = _scapy_interface_details,
        sniff_loop: Callable[[str, Callable[[object], None], threading.Event, threading.Event], None] = _scapy_sniff,
        connection_provider: Callable[[], ConnectionSnapshot] = collect_connections,
        process_name_provider: Callable[[int], str | None] | None = None,
        publisher: Callable[[EventEnvelope], object] | None = None,
        host_id: str = "unknown",
        on_finding: Callable[[PacketFinding], object] | None = None,
    ) -> None:
        self._on_finding = on_finding
        self.enabled = enabled
        self.packet_rate_threshold = packet_rate_threshold
        self.port_sweep_threshold = port_sweep_threshold
        self.window_seconds = window_seconds
        self._interface_provider = interface_provider
        self._interface_details_provider = interface_details_provider
        self._sniff_loop = sniff_loop
        self._connection_provider = connection_provider
        self._process_name_provider = process_name_provider or _lookup_process_name
        self._publisher = publisher
        self._host_id = host_id
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._capture_ready = threading.Event()
        self._publisher_thread: threading.Thread | None = None
        self._publisher_stop = threading.Event()
        self._publish_queue: queue.Queue[EventEnvelope] = queue.Queue(maxsize=PUBLISH_QUEUE_SIZE)
        self._packets: deque[PacketMetadata] = deque(maxlen=PACKET_RETENTION)
        self._packet_ids: deque[str] = deque()
        self._seen_packet_ids: set[str] = set()
        self._packet_times: deque[float] = deque(maxlen=5000)
        self._connection_snapshot = ConnectionSnapshot(available=False, connections=(), reason="Not sampled")
        self._connection_snapshot_at = 0.0
        self._findings: deque[PacketFinding] = deque(maxlen=FINDING_RETENTION)
        self._finding_ids: set[str] = set()
        self._stats = {
            "interface": None,
            "status": "Stopped",
            "readiness": "Unknown",
            "reason": "Packet capture has not been started.",
            "packets_received": 0,
            "session_packets_received": 0,
            "parse_errors": 0,
            "capture_errors": 0,
            "stream_publish_errors": 0,
            "started_at": None,
            "last_packet_at": None,
        }

    def _readiness(self) -> tuple[str, str | None]:
        missing: list[str] = []
        if importlib.util.find_spec("scapy") is None:
            missing.append("Scapy is not installed; install the project packet-capture extra")
        if platform.system() == "Windows" and not _windows_npcap_installed():
            missing.append("Npcap is not installed; install it with the driver enabled")
        if missing:
            return "Driver unavailable", ". ".join(missing) + "."
        if platform.system() == "Windows":
            try:
                from scapy.all import conf
            except ImportError:
                return "Driver unavailable", "Scapy could not load its packet capture provider."
            if not conf.use_pcap:
                return "Driver unavailable", "Scapy is not using the Npcap/libpcap capture provider."
        if not is_elevated():
            return "Permission required", "Packet capture needs administrator rights. Right-click start.bat and choose \"Run as administrator\"."
        return "Ready", None

    def interfaces(self) -> dict[str, object]:
        readiness, reason = self._readiness()
        if readiness in {"Driver unavailable"}:
            return {
                "available": False,
                "readiness": readiness,
                "reason": reason,
                "items": [],
                "labels": {},
                "default_interface": None,
            }
        try:
            names = self._interface_provider()
            labels, default_interface = self._interface_details_provider()
        except Exception as exc:
            logger.warning("packet capture interface enumeration failed: %s", exc)
            return {
                "available": False,
                "readiness": "Interface unavailable",
                "reason": "The packet capture library could not enumerate interfaces.",
                "items": [],
                "labels": {},
                "default_interface": None,
            }
        return {
            "available": bool(names),
            "readiness": readiness if names else "Interface unavailable",
            "reason": reason if names else "No capture interfaces were reported.",
            "items": names,
            "labels": {name: labels.get(name, name) for name in names},
            "default_interface": default_interface if default_interface in names else None,
        }

    def status(self) -> dict[str, object]:
        readiness, reason = self._readiness()
        with self._lock:
            if (
                self._stats["status"] == "Starting"
                and self._capture_ready.is_set()
                and self._thread is not None
                and self._thread.is_alive()
            ):
                self._stats["status"] = "Running"
            if self._stats["status"] == "Stopped":
                self._stats["readiness"] = readiness
                if reason and self._stats["status"] == "Stopped":
                    self._stats["reason"] = reason
            now = time.monotonic()
            while self._packet_times and now - self._packet_times[0] > self.window_seconds:
                self._packet_times.popleft()
            rate = len(self._packet_times) / max(1, self.window_seconds)
            result = dict(self._stats)
            result["packet_rate"] = round(rate, 2) if self._stats["status"] == "Running" else 0
            result["payload_capture"] = False
            result["retained_packet_count"] = len(self._packets)
            result["retention_limit"] = PACKET_RETENTION
            result["capture_enabled"] = self.enabled
            result["last_packet_at"] = self._stats["last_packet_at"]
            result["stream_publish_enabled"] = self._publisher is not None
            result["stream_publish_errors"] = int(self._stats.get("stream_publish_errors", 0))
            result["readiness"] = self._stats["readiness"]
            status = str(self._stats["status"])
            if status == "Running":
                result["state"] = "running"
            elif status == "Starting":
                result["state"] = "starting"
            elif status == "Error":
                result["state"] = "error"
            elif status != "Stopped" or not self.enabled or readiness != "Ready":
                result["state"] = "unavailable"
            else:
                result["state"] = "stopped"
            return result

    def start(self, interface: str) -> dict[str, object]:
        if not self.enabled:
            raise PacketCaptureError("Stopped", "Packet capture is disabled in configuration.")
        if not interface.strip():
            raise PacketCaptureError("Interface unavailable", "Select a capture interface.")
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                if self._stats["interface"] == interface:
                    return self.status()
                raise PacketCaptureError("Running", "Stop the current capture before selecting another interface.")
        readiness, reason = self._readiness()
        if readiness != "Ready":
            with self._lock:
                self._stats.update(status=readiness, readiness=readiness, reason=reason)
            raise PacketCaptureError(readiness, reason or readiness)
        try:
            interfaces = self._interface_provider()
        except Exception as exc:
            with self._lock:
                self._stats.update(
                    status="Interface unavailable",
                    readiness="Interface unavailable",
                    reason="The capture provider could not enumerate the selected interface.",
                )
            raise PacketCaptureError(
                "Interface unavailable",
                "The packet capture library could not enumerate interfaces.",
            ) from exc
        if interface not in interfaces:
            with self._lock:
                self._stats.update(
                    status="Interface unavailable",
                    readiness="Interface unavailable",
                    reason="The selected interface is not available to the capture provider.",
                )
            raise PacketCaptureError("Interface unavailable", "The selected interface is not available.")
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                if self._stats["interface"] == interface:
                    return self.status()
                raise PacketCaptureError("Running", "Stop the current capture before selecting another interface.")
            self._stop = threading.Event()
            self._capture_ready = threading.Event()
            self._stats.update(
                interface=interface,
                status="Starting",
                readiness="Ready",
                reason=None,
                started_at=datetime.now(timezone.utc).isoformat(),
                session_packets_received=0,
            )
            self._packet_times.clear()
            self._thread = threading.Thread(
                target=self._capture_worker,
                args=(interface, self._stop, self._capture_ready),
                name="rdp-packet-capture",
                daemon=True,
            )
            self._publisher_stop = threading.Event()
            if self._publisher is not None:
                self._publisher_thread = threading.Thread(
                    target=self._publish_worker,
                    args=(self._publisher_stop,),
                    name="rdp-packet-publisher",
                    daemon=True,
                )
                self._publisher_thread.start()
            else:
                self._publisher_thread = None
            self._thread.start()
        if self._capture_ready.wait(timeout=2):
            with self._lock:
                if self._stats["status"] == "Starting" and self._thread.is_alive():
                    self._stats["status"] = "Running"
        state = self.status()
        if state["status"] in {"Error", "Permission required", "Driver unavailable", "Interface unavailable"}:
            raise PacketCaptureError(str(state["status"]), str(state["reason"] or state["status"]))
        return state

    def _capture_worker(self, interface: str, stop: threading.Event, ready: threading.Event) -> None:
        try:
            self._sniff_loop(interface, self._on_packet, stop, ready)
            if not stop.is_set():
                raise RuntimeError("packet capture loop exited unexpectedly")
        except Exception as exc:
            logger.exception("packet capture failed on interface %s", interface)
            message = str(exc).lower()
            if any(word in message for word in ("access denied", "permission", "privilege", "requires elevation")):
                status = "Permission required"
            elif any(word in message for word in ("interface", "no such device", "device not found")):
                status = "Interface unavailable"
            elif any(word in message for word in ("pcap", "npcap", "driver")):
                status = "Driver unavailable"
            else:
                status = "Error"
            error_detail = str(exc).strip() or exc.__class__.__name__
            with self._lock:
                self._stats.update(
                    status=status,
                    readiness=status,
                    reason=f"Packet capture failed on {interface}: {error_detail}",
                    capture_errors=int(self._stats["capture_errors"]) + 1,
                )
        finally:
            ready.set()
            if stop.is_set():
                with self._lock:
                    if self._stats["status"] not in {"Error", "Permission required"}:
                        self._stats["status"] = "Stopped"
            self._stop_publisher_worker()

    def _publish_worker(self, stop: threading.Event) -> None:
        while not stop.is_set() or not self._publish_queue.empty():
            try:
                event = self._publish_queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                if self._publisher is not None:
                    self._publisher(event)
            except Exception:
                logger.exception("packet metadata was not published to the signed network stream")
                with self._lock:
                    self._stats["stream_publish_errors"] = int(self._stats["stream_publish_errors"]) + 1
            finally:
                self._publish_queue.task_done()

    def _stop_publisher_worker(self) -> None:
        self._publisher_stop.set()
        thread = self._publisher_thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=3)
            if thread.is_alive():
                with self._lock:
                    self._stats["stream_publish_errors"] = int(self._stats["stream_publish_errors"]) + self._publish_queue.qsize()
                    self._stats["reason"] = "Packet capture stopped, but some queued events did not finish publishing."

    def _on_packet(self, captured: object) -> None:
        now = time.monotonic()
        timestamp = datetime.now(timezone.utc)
        with self._lock:
            while self._packet_times and now - self._packet_times[0] > self.window_seconds:
                self._packet_times.popleft()
            self._packet_times.append(now)
            self._stats["packets_received"] = int(self._stats["packets_received"]) + 1
            self._stats["session_packets_received"] = int(self._stats["session_packets_received"]) + 1
            self._stats["last_packet_at"] = timestamp.isoformat()
        try:
            raw = bytes(captured)
            interface = str(self._stats["interface"] or "")
            timestamp_raw = getattr(captured, "time", None)
            if timestamp_raw is not None:
                timestamp = datetime.fromtimestamp(float(timestamp_raw), timezone.utc)
            with self._lock:
                self._stats["last_packet_at"] = timestamp.isoformat()
            packet = parse_ethernet_frame(raw, interface=interface, timestamp=timestamp)
        except Exception:
            with self._lock:
                self._stats["parse_errors"] = int(self._stats["parse_errors"]) + 1
            return
        packet = self._attribute_packet(packet)
        with self._lock:
            if packet.id in self._seen_packet_ids:
                return
            if len(self._packet_ids) >= PACKET_ID_RETENTION:
                expired = self._packet_ids.popleft()
                self._seen_packet_ids.discard(expired)
            self._packet_ids.append(packet.id)
            self._seen_packet_ids.add(packet.id)
            self._packets.append(packet)
            recent = list(self._packets)
            packet_count = len(self._packet_times)
            findings = evaluate_packet_rules(
                recent,
                now=timestamp,
                window_seconds=self.window_seconds,
                packet_rate_threshold=self.packet_rate_threshold,
                port_sweep_threshold=self.port_sweep_threshold,
                packet_count_override=packet_count,
            )
            new_findings: list[PacketFinding] = []
            for finding in findings:
                if finding.id in self._finding_ids:
                    continue
                new_findings.append(finding)
                self._finding_ids.add(finding.id)
                if len(self._finding_ids) > FINDING_RETENTION * 2:
                    retained = {item.id for item in self._findings}
                    self._finding_ids.intersection_update(retained)
                self._findings.append(finding)
        if self._on_finding is not None:
            for finding in new_findings:
                try:
                    self._on_finding(finding)
                except Exception:  # pragma: no cover - a reporting failure must not stop capture
                    logger.exception("packet finding callback failed")
        if self._publisher is not None:
            event = EventEnvelope(
                event_id=uuid.UUID(packet.id),
                timestamp=timestamp,
                host_id=self._host_id,
                kind=EventKind.PACKET,
                payload=PacketEvent(
                    interface=packet.interface,
                    source_ip=packet.source_ip,
                    destination_ip=packet.destination_ip,
                    source_port=packet.source_port,
                    destination_port=packet.destination_port,
                    protocol=packet.protocol,
                    packet_length=packet.packet_length,
                    tcp_flags=packet.tcp_flags,
                    network_protocol=packet.network_protocol,
                    transport_protocol=packet.transport_protocol,
                    packet_summary=packet.packet_summary,
                    dns_query=packet.dns_query,
                    dns_query_type=packet.dns_query_type,
                    tls_record_version=packet.tls_record_version,
                    pid=packet.pid,
                    process_name=packet.process_name,
                    process_attribution=packet.process_attribution,
                ),
            )
            try:
                self._publish_queue.put_nowait(event)
            except queue.Full:
                with self._lock:
                    self._stats["stream_publish_errors"] = int(self._stats["stream_publish_errors"]) + 1

    def _attribute_packet(self, packet: PacketMetadata) -> PacketMetadata:
        now = time.monotonic()
        if now - self._connection_snapshot_at >= 1.0:
            try:
                snapshot = self._connection_provider()
            except Exception:
                logger.warning("socket snapshot failed during packet process attribution", exc_info=True)
                snapshot = ConnectionSnapshot(available=False, connections=(), reason="Socket snapshot failed")
            with self._lock:
                self._connection_snapshot = snapshot
                self._connection_snapshot_at = now
        with self._lock:
            snapshot = self._connection_snapshot
        return correlate_packet_process(
            packet,
            snapshot,
            process_name_provider=self._process_name_provider,
        )

    def stop(self) -> dict[str, object]:
        with self._lock:
            thread = self._thread
            if thread is None or not thread.is_alive():
                if self._stats["status"] not in {"Driver unavailable", "Permission required", "Error", "Interface unavailable"}:
                    self._stats["status"] = "Stopped"
                return self.status()
            self._stop.set()
        thread.join(timeout=3)
        with self._lock:
            if thread.is_alive():
                self._stats.update(status="Error", readiness="Error", reason="Capture did not stop within the timeout.")
                raise PacketCaptureError("Error", "Packet capture did not stop within the timeout.")
            if self._stats["status"] not in {"Error", "Permission required"}:
                self._stats.update(status="Stopped", reason=None)
            self._thread = None
        self._stop_publisher_worker()
        return self.status()

    def packets(self, *, limit: int = 100, offset: int = 0) -> list[dict[str, object]]:
        with self._lock:
            items = list(self._packets)
        end = max(0, len(items) - offset)
        start = max(0, end - limit)
        return [asdict(item) for item in reversed(items[start:end])]

    def findings(self, *, limit: int = 100, offset: int = 0) -> list[dict[str, object]]:
        with self._lock:
            items = list(self._findings)
        end = max(0, len(items) - offset)
        start = max(0, end - limit)
        return [asdict(item) for item in reversed(items[start:end])]
