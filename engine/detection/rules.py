"""Deterministic feature rules. Each rule reports evidence; none is a verdict."""

from __future__ import annotations

from engine.detection.entropy_gate import entropy_gate_admits
from engine.detection.types import RuleResult
from engine.features.assembler import FeatureVector
from rdp_common.settings import DetectionConfig

RULE_HIGH_ENTROPY = "high_entropy_file_activity"
RULE_HIGH_RENAME = "high_file_rename_activity"
RULE_HIGH_WRITE = "high_file_write_activity"
RULE_UNUSUAL_PROCESS = "unusual_process_activity"
RULE_UNUSUAL_NETWORK = "unusual_network_activity"


def _idle(rule_id: str, plane: str, severity: str, evidence: str, details: dict) -> RuleResult:
    return RuleResult(
        rule_id=rule_id,
        plane=plane,  # type: ignore[arg-type]
        triggered=False,
        severity=severity,
        points=0,
        evidence=evidence,
        details=details,
    )


def evaluate_high_entropy(vector: FeatureVector, config: DetectionConfig) -> RuleResult:
    rule = config.rules.high_entropy
    details = {
        "entropy_mean": vector.file.entropy_mean,
        "entropy_max": vector.file.entropy_max,
        "entropy_sample_count": vector.file.entropy_sample_count,
        "file_event_count": vector.file.event_count,
    }
    if not rule.enabled:
        return _idle(RULE_HIGH_ENTROPY, "filesystem", rule.severity, "rule disabled", details)
    admitted, explanation = entropy_gate_admits(vector.file, config)
    if not admitted:
        return _idle(RULE_HIGH_ENTROPY, "filesystem", rule.severity, explanation, details)
    return RuleResult(
        rule_id=RULE_HIGH_ENTROPY,
        plane="filesystem",
        triggered=True,
        severity=rule.severity,
        points=rule.points,
        evidence=explanation + " (not a ransomware verdict)",
        details=details,
    )


def evaluate_high_rename(vector: FeatureVector, config: DetectionConfig) -> RuleResult:
    rule = config.rules.high_rename
    details = {
        "rename_count": vector.file.rename_count,
        "rename_rate_per_sec": vector.file.rename_rate_per_sec,
    }
    if not rule.enabled:
        return _idle(RULE_HIGH_RENAME, "filesystem", rule.severity, "rule disabled", details)
    triggered = vector.file.rename_count >= rule.rename_count or vector.file.rename_rate_per_sec >= rule.rename_rate_per_sec
    evidence = (
        f"rename_count={vector.file.rename_count} rename_rate_per_sec={vector.file.rename_rate_per_sec:.4f}"
    )
    return RuleResult(
        rule_id=RULE_HIGH_RENAME,
        plane="filesystem",
        triggered=triggered,
        severity=rule.severity,
        points=rule.points if triggered else 0,
        evidence=evidence,
        details=details,
    )


def evaluate_high_write(vector: FeatureVector, config: DetectionConfig) -> RuleResult:
    rule = config.rules.high_write
    rate = vector.file.write_bytes_per_sec
    details = {"write_bytes_per_sec": rate, "write_bytes_total": vector.file.write_bytes_total}
    if not rule.enabled:
        return _idle(RULE_HIGH_WRITE, "filesystem", rule.severity, "rule disabled", details)
    if rate is None:
        return _idle(RULE_HIGH_WRITE, "filesystem", rule.severity, "write_bytes_per_sec unset", details)
    triggered = rate >= rule.write_bytes_per_sec
    return RuleResult(
        rule_id=RULE_HIGH_WRITE,
        plane="filesystem",
        triggered=triggered,
        severity=rule.severity,
        points=rule.points if triggered else 0,
        evidence=f"write_bytes_per_sec={rate:.1f} threshold={rule.write_bytes_per_sec}",
        details=details,
    )


def evaluate_unusual_process(vector: FeatureVector, config: DetectionConfig) -> RuleResult:
    rule = config.rules.unusual_process
    host = vector.host
    details = {
        "cpu_max": host.cpu_max,
        "process_creation_count": host.process_creation_count,
        "unique_pid_count": host.unique_pid_count,
        "file_handles_max": host.file_handles_max,
        "host_event_count": host.event_count,
    }
    if not rule.enabled:
        return _idle(RULE_UNUSUAL_PROCESS, "host", rule.severity, "rule disabled", details)
    if host.event_count <= 0:
        return _idle(RULE_UNUSUAL_PROCESS, "host", rule.severity, "no host telemetry in window", details)
    cpu_hit = host.cpu_max is not None and host.cpu_max >= rule.cpu_max
    create_hit = host.process_creation_count >= rule.process_creation_count
    pid_hit = host.unique_pid_count >= rule.unique_pid_count
    handles_hit = host.file_handles_max is not None and host.file_handles_max >= rule.file_handles_max
    triggered = cpu_hit or create_hit or pid_hit or handles_hit
    evidence = (
        f"cpu_max={host.cpu_max} process_creation_count={host.process_creation_count} "
        f"unique_pid_count={host.unique_pid_count} file_handles_max={host.file_handles_max}"
    )
    return RuleResult(
        rule_id=RULE_UNUSUAL_PROCESS,
        plane="host",
        triggered=triggered,
        severity=rule.severity,
        points=rule.points if triggered else 0,
        evidence=evidence,
        details=details,
    )


def evaluate_unusual_network(vector: FeatureVector, config: DetectionConfig) -> RuleResult:
    rule = config.rules.unusual_network
    net = vector.network
    details = {
        "connection_count": net.connection_count,
        "unique_remote_endpoint_count": net.unique_remote_endpoint_count,
        "packet_count": net.packet_count,
        "packet_unique_destination_port_count": net.packet_unique_destination_port_count,
    }
    if not rule.enabled:
        return _idle(RULE_UNUSUAL_NETWORK, "network", rule.severity, "rule disabled", details)
    triggered = (
        net.connection_count >= rule.connection_count
        or net.unique_remote_endpoint_count >= rule.unique_remote_endpoint_count
        or net.packet_count >= rule.packet_count
        or net.packet_unique_destination_port_count >= rule.packet_port_fanout_count
    )
    evidence = (
        f"connection_count={net.connection_count} "
        f"unique_remote_endpoint_count={net.unique_remote_endpoint_count} "
        f"packet_count={net.packet_count} "
        f"packet_unique_destination_port_count={net.packet_unique_destination_port_count}"
    )
    return RuleResult(
        rule_id=RULE_UNUSUAL_NETWORK,
        plane="network",
        triggered=triggered,
        severity=rule.severity,
        points=rule.points if triggered else 0,
        evidence=evidence,
        details=details,
    )


def evaluate_rules(vector: FeatureVector, config: DetectionConfig) -> tuple[RuleResult, ...]:
    return (
        evaluate_high_entropy(vector, config),
        evaluate_high_rename(vector, config),
        evaluate_high_write(vector, config),
        evaluate_unusual_process(vector, config),
        evaluate_unusual_network(vector, config),
    )
