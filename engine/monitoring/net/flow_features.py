"""Aggregate counts from observed connections.

These are descriptive tallies of what the OS already reported. They are not
risk scores, C2 labels, or malice judgments.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from engine.monitoring.net.conn_tracker import ConnectionObservation


@dataclass(frozen=True)
class FlowFeatures:
    connection_count: int
    unique_remote_endpoints: int
    protocol_counts: dict[str, int]
    status_counts: dict[str, int]
    remote_port_counts: dict[int, int]
    unique_remote_address_count: int
    unique_remote_port_count: int


def summarize_flows(observations: tuple[ConnectionObservation, ...] | list[ConnectionObservation]) -> FlowFeatures:
    """Count protocols, states, and remote endpoints. Does not classify traffic."""

    protocol_counts: Counter[str] = Counter()
    status_counts: Counter[str] = Counter()
    remote_port_counts: Counter[int] = Counter()
    remotes: set[tuple[str, int]] = set()
    remote_addrs: set[str] = set()
    remote_ports: set[int] = set()

    for item in observations:
        protocol_counts[item.protocol] += 1
        if item.status is not None:
            status_counts[item.status] += 1
        if item.remote_addr is not None and item.remote_port is not None:
            remotes.add((item.remote_addr, item.remote_port))
            remote_port_counts[item.remote_port] += 1
            remote_addrs.add(item.remote_addr)
            remote_ports.add(item.remote_port)

    return FlowFeatures(
        connection_count=len(observations),
        unique_remote_endpoints=len(remotes),
        protocol_counts=dict(protocol_counts),
        status_counts=dict(status_counts),
        remote_port_counts=dict(remote_port_counts),
        unique_remote_address_count=len(remote_addrs),
        unique_remote_port_count=len(remote_ports),
    )
