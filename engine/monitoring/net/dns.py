"""Read-only DNS telemetry contract.

This slice does not query DNS, open UDP/53, or parse resolver caches.
If no local query log is configured, the snapshot is explicitly unavailable.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DnsRecord:
    name: str
    record_type: str
    answer: str | None = None


@dataclass(frozen=True)
class DnsSnapshot:
    available: bool
    records: tuple[DnsRecord, ...]
    reason: str | None = None


def collect_dns_snapshot() -> DnsSnapshot:
    """Report that DNS query telemetry is unavailable rather than performing lookups."""

    return DnsSnapshot(
        available=False,
        records=(),
        reason="no local DNS query log is configured; DNS lookups are not performed to generate telemetry",
    )
