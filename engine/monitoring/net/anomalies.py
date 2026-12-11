"""Host-socket anomaly rules.

These rules describe repeated or uncommon observations. They do not prove
compromise, and they never report confirmed exfiltration from a connection
existing alone. Per-flow byte totals are not invented.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass


@dataclass(frozen=True)
class FlowView:
    remote_addr: str | None
    remote_port: int | None
    protocol: str
    process_name: str | None
    pid: int | None
    bytes_sent: int | None = None
    bytes_recv: int | None = None


@dataclass(frozen=True)
class AnomalyFinding:
    rule_id: str
    summary: str
    evidence: str
    remote: str | None
    confidence_note: str


def evaluate_anomalies(
    flows: list[FlowView],
    *,
    repeated_endpoint_count: int = 5,
    burst_connection_count: int = 40,
    baseline_count: int | None = None,
    baseline_min_observations: int = 20,
    common_ports: set[int] | None = None,
) -> list[AnomalyFinding]:
    """Evaluate one window of observations. Insufficient history does not become a burst."""

    ports = common_ports if common_ports is not None else {53, 80, 123, 443, 587, 993}
    findings: list[AnomalyFinding] = []
    endpoints = Counter(
        f"{item.remote_addr}:{item.remote_port}/{item.protocol}"
        for item in flows
        if item.remote_addr and item.remote_port is not None
    )
    for endpoint, count in endpoints.items():
        if count >= repeated_endpoint_count:
            findings.append(
                AnomalyFinding(
                    rule_id="NET-REPEAT-01",
                    summary="Repeated connections to one remote endpoint",
                    evidence=f"{endpoint} observed {count} times in the supplied window",
                    remote=endpoint,
                    confidence_note="Repetition is an anomaly signal, not a malicious verdict.",
                )
            )
    uncommon = {
        item.remote_port
        for item in flows
        if item.remote_port is not None and item.remote_port not in ports and item.remote_addr
    }
    for port in sorted(uncommon):
        findings.append(
            AnomalyFinding(
                rule_id="NET-PORT-01",
                summary="Destination port is outside the configured common set",
                evidence=f"remote port {port} is not in {sorted(ports)}",
                remote=None,
                confidence_note="An unfamiliar port is not treated as proof of compromise.",
            )
        )
    if baseline_count is None or baseline_count < baseline_min_observations:
        findings.append(
            AnomalyFinding(
                rule_id="NET-BURST-01",
                summary="Connection-frequency baseline is not established",
                evidence=(
                    f"baseline observations={baseline_count}; "
                    f"at least {baseline_min_observations} are required before a burst is reported"
                ),
                remote=None,
                confidence_note="No frequency anomaly was raised.",
            )
        )
    elif len(flows) >= burst_connection_count and len(flows) >= baseline_count * 2:
        findings.append(
            AnomalyFinding(
                rule_id="NET-BURST-01",
                summary="Outbound connection count is above the recent baseline",
                evidence=f"window count={len(flows)} baseline count={baseline_count}",
                remote=None,
                confidence_note="This compares observation counts, not measured bytes.",
            )
        )
    if any(item.bytes_sent is None and item.bytes_recv is None for item in flows):
        findings.append(
            AnomalyFinding(
                rule_id="NET-BYTES-00",
                summary="Per-connection byte counters were not measured",
                evidence="psutil.net_connections does not provide per-flow byte totals",
                remote=None,
                confidence_note="No volume anomaly is produced from missing counters.",
            )
        )
    return findings


def traffic_assessment(*, file_rewrite_count: int, connection_count: int, bytes_sent: int | None) -> dict[str, str]:
    """Separate observation, pattern, and confirmation. Confirmation requires measured bytes."""

    if connection_count <= 0:
        label = "no_network_evidence"
        note = "No correlated connection was observed."
    elif file_rewrite_count > 0 and bytes_sent is not None and bytes_sent > 0:
        label = "unusual_outbound_traffic_measured"
        note = "File writes and a measured byte count occurred together. Exfiltration is not confirmed."
    elif file_rewrite_count > 0:
        label = "possible_exfiltration_pattern"
        note = "File rewrites and connections overlapped in time. No reliable byte transfer was measured."
    else:
        label = "suspicious_connection_observed"
        note = "A connection was observed. That alone is not data exfiltration."
    return {"label": label, "confirmed_exfiltration": "false", "note": note}
