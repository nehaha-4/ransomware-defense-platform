"""Assemble descriptive feature vectors from existing EventEnvelope telemetry.

Missing values stay unset. Zero is used only where a count of observed items is
actually zero. process_guid is copied from envelopes and is never synthesized.

Grouping (host-centric):
    Primary key: (host_id, process_guid, time_bucket) when process_guid is present.
    Fallback when process_guid is missing: (host_id, pid, time_bucket) if the
    payload reports a PID. If both identifiers are missing: (host_id, time_bucket)
    only. The fallback never invents a GUID string.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from statistics import fmean
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from engine.features.windows import TimeWindow, WindowName, group_into_tumbling_windows
from rdp_common.enums import FileOperation
from rdp_common.schemas.events import EventEnvelope, FileEvent, HostEvent, NetworkEvent, PacketEvent

P95_MIN_SAMPLES = 5


@dataclass(frozen=True)
class EntityKey:
    """Identity for one assembled vector. `process_guid` is never fabricated."""

    host_id: str
    process_guid: str | None
    pid: int | None
    window: TimeWindow

    @property
    def grouping_strategy(self) -> str:
        if self.process_guid is not None:
            return "host_id+process_guid+window"
        if self.pid is not None:
            return "host_id+pid+window"
        return "host_id+window"


class FileWindowFeatures(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_count: int = 0
    entropy_mean: float | None = None
    entropy_max: float | None = None
    entropy_p95: float | None = None
    entropy_sample_count: int = 0
    rename_count: int = 0
    delete_count: int = 0
    rename_rate_per_sec: float = 0.0
    delete_rate_per_sec: float = 0.0
    unique_extension_count: int = 0
    extensions: tuple[str, ...] = ()
    write_bytes_total: int | None = None
    write_bytes_per_sec: float | None = None


class HostWindowFeatures(BaseModel):
    model_config = ConfigDict(frozen=True)

    event_count: int = 0
    unique_pid_count: int = 0
    cpu_mean: float | None = None
    cpu_max: float | None = None
    cpu_min: float | None = None
    cpu_sample_count: int = 0
    memory_mean_bytes: float | None = None
    memory_max_bytes: int | None = None
    memory_sample_count: int = 0
    file_handles_mean: float | None = None
    file_handles_max: int | None = None
    file_handles_sample_count: int = 0
    process_creation_count: int = 0
    parent_child_pair_count: int = 0
    parent_child_pairs: tuple[tuple[int, int], ...] = ()


class NetworkWindowFeatures(BaseModel):
    model_config = ConfigDict(frozen=True)

    connection_count: int = 0
    unique_remote_address_count: int = 0
    unique_remote_port_count: int = 0
    unique_remote_endpoint_count: int = 0
    status_counts: dict[str, int] = Field(default_factory=dict)
    protocol_counts: dict[str, int] = Field(default_factory=dict)
    pid_known_count: int = 0
    pid_unset_count: int = 0
    bytes_sent_total: int | None = None
    bytes_recv_total: int | None = None
    packet_count: int = 0
    packet_unique_destination_port_count: int = 0


class FeatureVector(BaseModel):
    """Descriptive window aggregates. Not a risk score or detection."""

    model_config = ConfigDict(frozen=True)

    host_id: str
    process_guid: str | None = None
    pid: int | None = None
    grouping_strategy: str
    window_name: WindowName
    window_start: datetime
    window_end: datetime
    window_mode: str
    event_count: int
    source_event_ids: tuple[UUID, ...]
    file: FileWindowFeatures
    host: HostWindowFeatures
    network: NetworkWindowFeatures


def _payload_pid(envelope: EventEnvelope) -> int | None:
    return getattr(envelope.payload, "pid", None)


def entity_key_for(envelope: EventEnvelope, window: TimeWindow) -> EntityKey:
    """Build the grouping key. Does not create a process_guid."""

    guid = envelope.process_guid
    if guid is None:
        guid = getattr(envelope.payload, "process_guid", None)
    if guid is not None:
        return EntityKey(host_id=envelope.host_id, process_guid=guid, pid=None, window=window)
    return EntityKey(
        host_id=envelope.host_id,
        process_guid=None,
        pid=_payload_pid(envelope),
        window=window,
    )


def nearest_rank_percentile(values: Sequence[float], percentile: float) -> float:
    """Inclusive nearest-rank percentile. `percentile` is in (0, 100]."""

    if not values:
        raise ValueError("percentile requires at least one value")
    if percentile <= 0 or percentile > 100:
        raise ValueError("percentile must be in (0, 100]")
    ordered = sorted(values)
    rank = math.ceil(percentile / 100.0 * len(ordered))
    return ordered[rank - 1]


def _rate(count: int, duration_seconds: float) -> float:
    if duration_seconds <= 0:
        return 0.0
    return count / duration_seconds


def _numeric_stats(values: Sequence[int | float]) -> tuple[float | None, float | None, float | None, int]:
    if not values:
        return None, None, None, 0
    as_float = [float(v) for v in values]
    return fmean(as_float), max(as_float), min(as_float), len(as_float)


def _assemble_file(events: Sequence[FileEvent], duration_seconds: float) -> FileWindowFeatures:
    entropies = [item.entropy for item in events if item.entropy is not None]
    entropy_mean, entropy_max, _, entropy_n = _numeric_stats(entropies)
    entropy_p95 = (
        nearest_rank_percentile(entropies, 95.0) if len(entropies) >= P95_MIN_SAMPLES else None
    )
    rename_count = sum(1 for item in events if item.operation is FileOperation.RENAME)
    delete_count = sum(1 for item in events if item.operation is FileOperation.DELETE)
    extensions = tuple(sorted({item.extension for item in events if item.extension}))
    written = [item.bytes_written for item in events if item.bytes_written is not None]
    write_total = sum(written) if written else None
    write_rate = None if write_total is None else _rate(write_total, duration_seconds)
    return FileWindowFeatures(
        event_count=len(events),
        entropy_mean=entropy_mean,
        entropy_max=entropy_max,
        entropy_p95=entropy_p95,
        entropy_sample_count=entropy_n,
        rename_count=rename_count,
        delete_count=delete_count,
        rename_rate_per_sec=_rate(rename_count, duration_seconds),
        delete_rate_per_sec=_rate(delete_count, duration_seconds),
        unique_extension_count=len(extensions),
        extensions=extensions,
        write_bytes_total=write_total,
        write_bytes_per_sec=write_rate,
    )


def _assemble_host(events: Sequence[HostEvent]) -> HostWindowFeatures:
    pids = {item.pid for item in events}
    cpu_vals = [item.cpu_percent for item in events if item.cpu_percent is not None]
    mem_vals = [item.memory_bytes for item in events if item.memory_bytes is not None]
    fd_vals = [item.file_handles for item in events if item.file_handles is not None]
    cpu_mean, cpu_max, cpu_min, cpu_n = _numeric_stats(cpu_vals)
    mem_mean, mem_max, _, mem_n = _numeric_stats(mem_vals)
    fd_mean, fd_max, _, fd_n = _numeric_stats(fd_vals)
    pairs = sorted({(item.parent_pid, item.pid) for item in events if item.parent_pid is not None})
    return HostWindowFeatures(
        event_count=len(events),
        unique_pid_count=len(pids),
        cpu_mean=cpu_mean,
        cpu_max=cpu_max,
        cpu_min=cpu_min,
        cpu_sample_count=cpu_n,
        memory_mean_bytes=mem_mean,
        memory_max_bytes=int(mem_max) if mem_max is not None else None,
        memory_sample_count=mem_n,
        file_handles_mean=fd_mean,
        file_handles_max=int(fd_max) if fd_max is not None else None,
        file_handles_sample_count=fd_n,
        process_creation_count=sum(1 for item in events if item.create_time is not None),
        parent_child_pair_count=len(pairs),
        parent_child_pairs=tuple(pairs),
    )


def _assemble_network(
    events: Sequence[NetworkEvent],
    packets: Sequence[PacketEvent] = (),
) -> NetworkWindowFeatures:
    remotes: set[tuple[str, int]] = set()
    remote_addrs: set[str] = set()
    remote_ports: set[int] = set()
    statuses: Counter[str] = Counter()
    protocols: Counter[str] = Counter()
    pid_known = 0
    pid_unset = 0
    sent_vals: list[int] = []
    recv_vals: list[int] = []
    for item in events:
        protocols[item.protocol] += 1
        if item.status is not None:
            statuses[item.status] += 1
        if item.pid is None:
            pid_unset += 1
        else:
            pid_known += 1
        if item.remote_addr is not None and item.remote_port is not None:
            addr = str(item.remote_addr)
            remotes.add((addr, item.remote_port))
            remote_addrs.add(addr)
            remote_ports.add(item.remote_port)
        elif item.remote_addr is not None:
            remote_addrs.add(str(item.remote_addr))
        elif item.remote_port is not None:
            remote_ports.add(item.remote_port)
        if item.bytes_sent is not None:
            sent_vals.append(item.bytes_sent)
        if item.bytes_recv is not None:
            recv_vals.append(item.bytes_recv)
    packet_ports = {
        item.destination_port
        for item in packets
        if item.destination_port is not None
    }
    return NetworkWindowFeatures(
        connection_count=len(events),
        unique_remote_address_count=len(remote_addrs),
        unique_remote_port_count=len(remote_ports),
        unique_remote_endpoint_count=len(remotes),
        status_counts=dict(sorted(statuses.items())),
        protocol_counts=dict(sorted(protocols.items())),
        pid_known_count=pid_known,
        pid_unset_count=pid_unset,
        bytes_sent_total=sum(sent_vals) if sent_vals else None,
        bytes_recv_total=sum(recv_vals) if recv_vals else None,
        packet_count=len(packets),
        packet_unique_destination_port_count=len(packet_ports),
    )


def assemble_window(
    envelopes: Sequence[EventEnvelope],
    window: TimeWindow,
    *,
    host_id: str,
    process_guid: str | None = None,
    pid: int | None = None,
    grouping_strategy: str | None = None,
) -> FeatureVector:
    """Aggregate envelopes already assigned to one entity+window. Empty lists are valid."""

    files = [env.payload for env in envelopes if isinstance(env.payload, FileEvent)]
    hosts = [env.payload for env in envelopes if isinstance(env.payload, HostEvent)]
    nets = [env.payload for env in envelopes if isinstance(env.payload, NetworkEvent)]
    packets = [env.payload for env in envelopes if isinstance(env.payload, PacketEvent)]
    ids = tuple(sorted((env.event_id for env in envelopes), key=str))
    strategy = grouping_strategy or (
        "host_id+process_guid+window"
        if process_guid is not None
        else "host_id+pid+window"
        if pid is not None
        else "host_id+window"
    )
    return FeatureVector(
        host_id=host_id,
        process_guid=process_guid,
        pid=pid,
        grouping_strategy=strategy,
        window_name=window.name,
        window_start=window.start,
        window_end=window.end,
        window_mode=window.mode,
        event_count=len(envelopes),
        source_event_ids=ids,
        file=_assemble_file(files, window.duration_seconds),
        host=_assemble_host(hosts),
        network=_assemble_network(nets, packets),
    )


def assemble_empty(host_id: str, window: TimeWindow) -> FeatureVector:
    """Feature vector for a window with no events. Counts are zero; stats are unset."""

    return assemble_window([], window, host_id=host_id)


def group_envelopes(
    envelopes: Sequence[EventEnvelope] | Iterable[EventEnvelope],
    name: WindowName,
) -> dict[EntityKey, list[EventEnvelope]]:
    grouped: dict[EntityKey, list[EventEnvelope]] = {}
    by_window = group_into_tumbling_windows(envelopes, name)
    for window, bucket in by_window.items():
        for envelope in bucket:
            key = entity_key_for(envelope, window)
            grouped.setdefault(key, []).append(envelope)
    return grouped


def assemble_for_window(
    envelopes: Sequence[EventEnvelope] | Iterable[EventEnvelope],
    name: WindowName,
) -> list[FeatureVector]:
    """Tumbling assembly for one window size. Empty input yields an empty list."""

    vectors: list[FeatureVector] = []
    for key, bucket in group_envelopes(envelopes, name).items():
        vectors.append(
            assemble_window(
                bucket,
                key.window,
                host_id=key.host_id,
                process_guid=key.process_guid,
                pid=key.pid,
                grouping_strategy=key.grouping_strategy,
            )
        )
    vectors.sort(
        key=lambda item: (
            item.window_start.isoformat(),
            item.host_id,
            item.process_guid or "",
            item.pid if item.pid is not None else -1,
        )
    )
    return vectors


def assemble_all_architecture_windows(
    envelopes: Sequence[EventEnvelope] | Iterable[EventEnvelope],
) -> list[FeatureVector]:
    materialised = list(envelopes)
    vectors: list[FeatureVector] = []
    for name in (WindowName.FIVE_SECONDS, WindowName.THIRTY_SECONDS, WindowName.FIVE_MINUTES):
        vectors.extend(assemble_for_window(materialised, name))
    return vectors


def vector_as_plain_dict(vector: FeatureVector) -> dict[str, Any]:
    """JSON-ready dump for cache/tests. Contains no risk or detection fields."""

    return vector.model_dump(mode="json")
