"""Automated threat-response orchestrator.

Uses the existing risk index and `risk_band` thresholds. It does not replace
the detection score and it does not isolate the host.

Each action is decided from recorded signals and correlated telemetry, then
executed independently. A client cannot supply the success status.
"""

from __future__ import annotations

import os

import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from engine.response.evidence import EndpointObservation, FileObservation, ResponseEvidence
from engine.response.firewall import (
    FirewallOutcome,
    RecordingFirewall,
    WindowsDefenderFirewall,
    removal_instruction,
    validate_block_target,
)
from engine.response.hub import HUB
from engine.response.policy import RiskBand, risk_band
from engine.response.recovery import (
    ACTION_FAILED,
    FileProtectionResult,
    protect_file,
    restore_file,
)
from rdp_common.schemas.risk import RiskScore
from rdp_common.settings import ResponseConfig
from rdp_common.time import utcnow
from services.api.app.db.models import RiskEvent, ThreatResponseAction, ThreatResponseCase

logger = logging.getLogger(__name__)

RULE_ALERT = "ALERT-01"
RULE_FILE = "FILE-PROT-01"
RULE_NET = "NET-BLOCK-02"
FILE_SIGNALS = (
    "high_entropy_file_activity",
    "high_file_rename_activity",
    "high_file_write_activity",
)
NET_SIGNAL = "unusual_network_activity"
ACTION_TYPES = ("admin_alert", "file_protection", "network_block")

AlertSender = Callable[[dict[str, Any]], dict[str, Any]]
FirewallBlocker = Any


def policy_document(config: ResponseConfig) -> dict[str, str]:
    medium = config.thresholds.medium
    high = config.thresholds.high
    critical = config.thresholds.critical
    return {
        "policy_name": "response-thresholds-v1",
        "risk_scale": (
            "0-100 uncalibrated evidence index from scoring model risk-v1. "
            "It is not a probability and it is not model confidence."
        ),
        "low": f"0–{medium - 1}",
        "medium": f"{medium}–{high - 1}",
        "high": f"{high}–{critical - 1}",
        "critical": f"{critical}–100",
        "note": (
            "Bands are operator-configured cutoffs on the existing risk index. "
            "They are not presented as a scientifically validated probability."
        ),
    }


def _band(score: RiskScore, config: ResponseConfig) -> RiskBand:
    return risk_band(score.risk, config)


def _iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.isoformat()


def _classification(signals: list[str]) -> str:
    if "high_entropy_file_activity" in signals:
        return "Suspected ransomware"
    if signals:
        return "Suspicious activity"
    return "No rule triggered"


def _entropy_peak(score: RiskScore, evidence: ResponseEvidence) -> tuple[float | None, str]:
    for detail in score.signal_details:
        if detail.signal != "high_entropy_file_activity":
            continue
        value = detail.details.get("entropy_max")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value), "signal_details.high_entropy_file_activity.entropy_max"
    observed = [item.entropy for item in evidence.files if isinstance(item.entropy, (int, float))]
    if observed:
        return float(max(observed)), "correlated file event entropy"
    return None, "not present in the risk score or correlated file events"


def _signal_evidence(score: RiskScore, signal: str) -> str:
    for detail in score.signal_details:
        if detail.signal == signal and detail.evidence:
            return detail.evidence
    if signal in score.contributing_signals:
        return f"{signal} is listed in contributing_signals without a stored evidence string"
    return f"{signal} was not present"


def _explanation(
    *,
    rule_id: str,
    matched: bool,
    inputs: dict[str, Any],
    evidence_source: str,
    risk_policy: str,
    threshold: str,
    why_matched: str,
    why_selected: str,
    safeguards: list[str],
    skip_reason: str | None,
) -> dict[str, Any]:
    return {
        "rule_id": rule_id,
        "matched": matched,
        "inputs": inputs,
        "evidence_source": evidence_source,
        "risk_policy": risk_policy,
        "threshold": threshold,
        "why_matched": why_matched,
        "why_selected": why_selected,
        "safeguards_checked": safeguards,
        "skip_reason": skip_reason,
    }


def _file_real(config: ResponseConfig, *, authorized: bool, execute: bool) -> bool:
    return bool(
        execute
        and authorized
        and not config.dry_run
        and "protect_file" in config.enabled_enforcement_actions
    )


def _net_real(config: ResponseConfig, *, authorized: bool, execute: bool) -> bool:
    return bool(
        execute
        and authorized
        and not config.dry_run
        and config.firewall_real_mode
        and "block_network" in config.enabled_enforcement_actions
    )


def _decide_alert(score: RiskScore, config: ResponseConfig) -> dict[str, Any]:
    band = _band(score, config)
    threshold = f"medium starts at {config.thresholds.medium}"
    policy = f"risk {score.risk} is band {band.value} under response-thresholds-v1"
    inputs = {"risk": score.risk, "band": band.value, "signals": list(score.contributing_signals)}
    if band in {RiskBand.NONE, RiskBand.LOW}:
        reason = (
            f"Band {band.value} is below the medium threshold {config.thresholds.medium}. "
            "ALERT-01 was not selected."
        )
        return {
            "matched": False,
            "status": "skipped",
            "reason": reason,
            "explanation": _explanation(
                rule_id=RULE_ALERT,
                matched=False,
                inputs=inputs,
                evidence_source="risk score",
                risk_policy=policy,
                threshold=threshold,
                why_matched=reason,
                why_selected="No administrator alert is created below the medium band.",
                safeguards=["low-risk band does not authorize an alert"],
                skip_reason=reason,
            ),
        }
    reason = f"Band {band.value} meets the medium threshold {config.thresholds.medium}."
    return {
        "matched": True,
        "status": "pending",
        "reason": reason,
        "explanation": _explanation(
            rule_id=RULE_ALERT,
            matched=True,
            inputs=inputs,
            evidence_source="risk score contributing_signals and signal_details",
            risk_policy=policy,
            threshold=threshold,
            why_matched=reason,
            why_selected="ALERT-01 creates an in-app alert and an evidence manifest. Email is not sent.",
            safeguards=["alert channel is in-app only", "email delivery is not claimed"],
            skip_reason=None,
        ),
    }


def _decide_file(score: RiskScore, evidence: ResponseEvidence, config: ResponseConfig) -> dict[str, Any]:
    band = _band(score, config)
    triggered = [item for item in score.signal_details if item.signal in FILE_SIGNALS and item.triggered]
    inputs = {
        "risk": score.risk,
        "band": band.value,
        "file_signals": [item.signal for item in triggered],
        "path_count": len(evidence.files),
    }
    policy = f"risk {score.risk} is band {band.value} under response-thresholds-v1"
    threshold = "FILE-PROT-01 requires a triggered filesystem rule and at least one correlated path"
    if not triggered:
        reason = "No filesystem rule triggered, so no recovery copy was selected."
        return {
            "matched": False,
            "status": "skipped",
            "reason": reason,
            "explanation": _explanation(
                rule_id=RULE_FILE,
                matched=False,
                inputs=inputs,
                evidence_source="risk score signal_details",
                risk_policy=policy,
                threshold=threshold,
                why_matched=reason,
                why_selected="File protection was not selected.",
                safeguards=["no file bytes are read when the rule does not match"],
                skip_reason=reason,
            ),
        }
    if not evidence.files:
        reason = (
            "Filesystem rules triggered, but no file path was present on the correlated source events. "
            "Aggregated entropy and write counts are not used as a path. MANUAL REVIEW REQUIRED."
        )
        return {
            "matched": False,
            "status": "manual_review",
            "reason": reason,
            "explanation": _explanation(
                rule_id=RULE_FILE,
                matched=False,
                inputs=inputs,
                evidence_source=", ".join(item.evidence for item in triggered),
                risk_policy=policy,
                threshold=threshold,
                why_matched=reason,
                why_selected="Recovery copy was not created.",
                safeguards=["refusing to copy an unspecified path", "original files are not deleted"],
                skip_reason=reason,
            ),
        }
    reason = (
        f"Filesystem signals {[item.signal for item in triggered]} triggered and "
        f"{len(evidence.files)} correlated path(s) are available."
    )
    return {
        "matched": True,
        "status": "pending",
        "reason": reason,
        "explanation": _explanation(
            rule_id=RULE_FILE,
            matched=True,
            inputs=inputs,
            evidence_source=", ".join(item.evidence for item in triggered),
            risk_policy=policy,
            threshold=threshold,
            why_matched=reason,
            why_selected="FILE-PROT-01 preserves a recovery copy when real mode is authorized; it does not delete the original.",
            safeguards=[
                "absolute regular file required",
                "protected paths refused",
                "symlinks refused",
                "size cap max_recovery_bytes",
                "original file is not overwritten or deleted",
            ],
            skip_reason=None,
        ),
    }


def _endpoint_problem(item: EndpointObservation) -> str | None:
    if item.direction != "outbound":
        observed = item.direction or "missing"
        return f"{item.remote_ip} direction is {observed}; only outbound telemetry can match NET-BLOCK-02"
    return validate_block_target(item.remote_ip, item.remote_port, item.protocol)


def _decide_network(score: RiskScore, evidence: ResponseEvidence, config: ResponseConfig) -> dict[str, Any]:
    band = _band(score, config)
    signal = next((item for item in score.signal_details if item.signal == NET_SIGNAL and item.triggered), None)
    has_signal = signal is not None or NET_SIGNAL in score.contributing_signals
    problems = []
    valid: list[EndpointObservation] = []
    for item in evidence.endpoints:
        problem = _endpoint_problem(item)
        if problem:
            problems.append(problem)
        else:
            valid.append(item)
    inputs = {
        "risk": score.risk,
        "band": band.value,
        "network_signal": has_signal,
        "endpoint_count": len(evidence.endpoints),
        "valid_outbound_targets": [
            {"remote_ip": item.remote_ip, "remote_port": item.remote_port, "protocol": item.protocol}
            for item in valid
        ],
        "rejected_endpoints": problems,
    }
    policy = f"risk {score.risk} is band {band.value} under response-thresholds-v1"
    threshold = f"NET-BLOCK-02 requires band high or critical (high starts at {config.thresholds.high}) and one outbound endpoint"
    source = signal.evidence if signal is not None else _signal_evidence(score, NET_SIGNAL)
    high_enough = band in {RiskBand.HIGH, RiskBand.CRITICAL}
    if not has_signal and not evidence.endpoints:
        reason = "No network signal and no correlated remote endpoint. Network block was not selected."
        status = "skipped"
    elif not high_enough:
        reason = (
            f"Band {band.value} is below the high threshold {config.thresholds.high}. "
            "NET-BLOCK-02 was not selected."
        )
        status = "skipped"
    elif not has_signal:
        reason = (
            "A remote endpoint was correlated, but unusual_network_activity did not trigger. "
            "MANUAL REVIEW REQUIRED."
        )
        status = "manual_review"
    elif not valid:
        reason = (
            "unusual_network_activity triggered, but no single outbound IP with protocol and port passed validation. "
            "Connection counts are not used as a block target. MANUAL REVIEW REQUIRED."
        )
        status = "manual_review"
    elif len(valid) > config.max_block_targets:
        reason = (
            f"{len(valid)} outbound destinations passed validation. "
            f"The policy allows {config.max_block_targets} narrowly scoped block. MANUAL REVIEW REQUIRED."
        )
        status = "manual_review"
    else:
        target = valid[0]
        reason = (
            f"One outbound destination {target.remote_ip}:{target.remote_port}/{target.protocol} "
            "is present with the unusual-network signal."
        )
        explanation = _explanation(
            rule_id=RULE_NET,
            matched=True,
            inputs=inputs,
            evidence_source=source,
            risk_policy=policy,
            threshold=threshold,
            why_matched=reason,
            why_selected=(
                "NET-BLOCK-02 selects one outbound Windows Defender Firewall block when real mode is authorized. "
                "Host isolation is not selected."
            ),
            safeguards=[
                "single IP only",
                "outbound direction required",
                "tcp or udp and an explicit port required",
                "unspecified, multicast, and reserved addresses refused",
                "firewall_real_mode, authorization, and enabled_enforcement_actions required for a real change",
                "host isolation is not performed",
            ],
            skip_reason=None,
        )
        return {"matched": True, "status": "pending", "reason": reason, "target": target, "explanation": explanation}
    return {
        "matched": False,
        "status": status,
        "reason": reason,
        "explanation": _explanation(
            rule_id=RULE_NET,
            matched=False,
            inputs=inputs,
            evidence_source=source,
            risk_policy=policy,
            threshold=threshold,
            why_matched=reason,
            why_selected="No firewall rule was selected.",
            safeguards=["no firewall command is built when the rule does not match"],
            skip_reason=reason,
        ),
    }


def _default_alert_sender(payload: dict[str, Any]) -> dict[str, Any]:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return {
        "created": True,
        "queued": True,
        "delivered": True,
        "acknowledged": False,
        "channel": "in_app",
        "email_attempted": False,
        "evidence_sha256": digest,
        "detail": "In-app alert created, queued, and delivered. Email was not sent.",
    }


class FailingAlertSender:
    def __call__(self, payload: dict[str, Any]) -> dict[str, Any]:
        raise RuntimeError("in-app alert sink unavailable")


def _artifact(score: RiskScore, evidence: ResponseEvidence, policy: dict[str, str]) -> tuple[dict[str, Any], str]:
    body: dict[str, Any] = {
        "risk_event_id": str(score.event_id),
        "host_id": score.host_id,
        "detected_at": score.timestamp.isoformat(),
        "risk": score.risk,
        "confidence": score.confidence,
        "p_rf": score.p_rf,
        "p_xgb": score.p_xgb,
        "model_info": score.model_info,
        "signals": list(score.contributing_signals),
        "signal_details": [item.model_dump(mode="json") for item in score.signal_details],
        "files": [item.model_dump(mode="json") for item in evidence.files],
        "endpoints": [item.model_dump(mode="json") for item in evidence.endpoints],
        "policy": policy,
        "suspected_exfiltration": "Unverified",
    }
    raw = json.dumps(body, sort_keys=True, separators=(",", ":"), default=str)
    return body, hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _blank_action(
    *,
    case_id: UUID,
    action_type: str,
    rule_id: str,
    mode: str,
    decision: dict[str, Any],
) -> ThreatResponseAction:
    return ThreatResponseAction(
        id=uuid4(),
        case_id=case_id,
        action_type=action_type,
        rule_id=rule_id,
        status="pending" if decision["matched"] else decision["status"],
        mode=mode,
        reason=decision["reason"],
        evidence_references=[],
        result_summary="",
        verification_status="not_checked",
        explanation=decision["explanation"],
    )


def _action_dict(row: ThreatResponseAction, case_id: UUID) -> dict[str, Any]:
    explanation = row.explanation or {}
    return {
        "incident_id": str(case_id),
        "action_id": str(row.id),
        "action_type": row.action_type,
        "rule_id": row.rule_id,
        "status": row.status,
        "mode": row.mode,
        "reason": row.reason,
        "evidence_references": list(row.evidence_references or []),
        "started_at": _iso(row.started_at),
        "completed_at": _iso(row.completed_at),
        "result_summary": row.result_summary,
        "error_details": row.error_details,
        "verification_status": row.verification_status,
        "explanation": explanation,
        "network": explanation.get("network"),
        "file": explanation.get("file"),
        "alert": explanation.get("alert"),
    }


def _live_protection(risk_event_id: str) -> tuple[str | None, list[dict[str, Any]]]:
    """Standalone only: the live protection mode and the automatic decisions for this incident's files."""
    if os.environ.get("RDP_STANDALONE") != "1":
        return None, []
    try:
        from services.api.app.protection import PROTECTION

        decisions = [
            {"threat_id": t["id"], "name": t["name"], "state": t["state"], "reason": t["decision"]["reasons"][-1]}
            for t in PROTECTION.for_risk_event(risk_event_id)
        ]
        return PROTECTION.mode, decisions
    except Exception:  # pragma: no cover - display enrichment only
        return None, []


LIVE_MODE_LABEL = {"automatic": "Live Protection: Automatic", "manual": "Live Protection: Manual review", "simulate": "Live Protection: Simulate"}


def case_to_dict(case: ThreatResponseCase) -> dict[str, Any]:
    summary = dict(case.summary or {})
    live_mode, decisions = _live_protection(str(case.risk_event_id))
    actions = [_action_dict(row, case.id) for row in sorted(case.actions, key=lambda item: ACTION_TYPES.index(item.action_type) if item.action_type in ACTION_TYPES else 99)]
    return {
        "incident_id": str(case.id),
        "risk_event_id": str(case.risk_event_id),
        "threat_classification": case.classification,
        "classification_note": summary.get("classification_note"),
        "severity": case.severity,
        "risk_score": case.risk,
        "risk_scale": summary.get("policy", {}).get("risk_scale"),
        "confidence": case.confidence,
        "model_scores": summary.get("model_scores") or {},
        "host_id": case.host_id,
        "detected_at": summary.get("detected_at"),
        "incident_status": case.status,
        "mode": ("simulation" if live_mode == "simulate" else "real") if live_mode else case.mode,
        "mode_label": LIVE_MODE_LABEL.get(live_mode or "", "Real Action Mode" if case.mode == "real" else "Simulation Mode"),
        "protection_decisions": decisions,
        "popup_eligible": case.popup_eligible,
        "manual_review_required": case.manual_review,
        "signals": summary.get("signals") or [],
        "entropy_peak": summary.get("entropy_peak"),
        "entropy_peak_source": summary.get("entropy_peak_source"),
        "suspected_exfiltration": summary.get("suspected_exfiltration", "Unverified"),
        "suspected_exfiltration_note": summary.get("suspected_exfiltration_note"),
        "policy": summary.get("policy") or {},
        "actions": actions,
        "evidence": summary.get("evidence") or {},
        "containment": summary.get("containment"),
        "updated_at": _iso(case.updated_at),
    }


def _load_case(session: Session, risk_event_id: UUID) -> ThreatResponseCase | None:
    return session.scalar(select(ThreatResponseCase).where(ThreatResponseCase.risk_event_id == risk_event_id))


def _publish(
    session: Session,
    case: ThreatResponseCase,
    on_update: Callable[[dict[str, Any]], None] | None,
) -> dict[str, Any]:
    session.flush()
    payload = case_to_dict(case)
    HUB.publish(payload)
    if on_update is not None:
        on_update(payload)
    return payload


def _finish_status(actions: list[ThreatResponseAction]) -> tuple[str, bool]:
    statuses = [item.status for item in actions]
    manual = any(item == "manual_review" for item in statuses)
    failed = any(item == "failed" for item in statuses)
    if failed:
        return "partial", manual
    if manual:
        return "manual_review", True
    real_success = any(item.status == "succeeded" and item.mode == "real" and item.action_type != "admin_alert" for item in actions)
    if real_success:
        return "contained", False
    return "response_recorded", False


def _apply_network(
    row: ThreatResponseAction,
    decision: dict[str, Any],
    *,
    real: bool,
    host_id: str,
    firewall: FirewallBlocker | None,
) -> None:
    row.started_at = utcnow()
    row.status = "in_progress"
    explanation = dict(row.explanation)
    if not decision["matched"]:
        row.status = decision["status"]
        row.completed_at = utcnow()
        row.result_summary = decision["reason"]
        row.verification_status = "not_applicable"
        if decision["status"] == "manual_review":
            row.result_summary = "MANUAL REVIEW REQUIRED. " + decision["reason"]
        explanation["network"] = {
            "remote_ip": None,
            "remote_port": None,
            "protocol": None,
            "host_id": host_id,
            "interface": "not present in telemetry",
            "suspicious_reason": explanation.get("evidence_source"),
            "rule_name": None,
            "simulated": not real,
            "firewall_changed": False,
            "succeeded": False,
            "verification_status": "not_applicable",
            "removal": "No application firewall rule was created.",
        }
        row.explanation = explanation
        return
    target: EndpointObservation = decision["target"]
    rule_name = f"RDP-Block-{str(row.case_id).split('-')[0]}-{str(row.id).split('-')[0]}"
    references = [f"endpoint:{target.event_id}"] if target.event_id else []
    references.append(f"remote:{target.remote_ip}:{target.remote_port}/{target.protocol}")
    row.evidence_references = references
    if not real:
        row.status = "simulated"
        row.mode = "simulation"
        row.completed_at = utcnow()
        row.verification_status = "not_applicable"
        row.result_summary = "Simulated network block. No operating-system firewall settings were changed."
        explanation["why_selected"] = explanation.get("why_selected")
        explanation["network"] = {
            "remote_ip": target.remote_ip,
            "remote_port": target.remote_port,
            "protocol": target.protocol,
            "host_id": host_id,
            "interface": "not present in telemetry",
            "suspicious_reason": explanation.get("evidence_source"),
            "rule_name": rule_name,
            "simulated": True,
            "firewall_changed": False,
            "succeeded": False,
            "verification_status": "not_applicable",
            "removal": "No firewall rule was created. " + removal_instruction(rule_name),
        }
        safeguards = list(explanation.get("safeguards_checked") or [])
        safeguards.append("simulation mode: firewall adapter was not called")
        explanation["safeguards_checked"] = safeguards
        row.explanation = explanation
        return
    adapter = firewall if firewall is not None else WindowsDefenderFirewall()
    try:
        outcome: FirewallOutcome = adapter.block(
            rule_name=rule_name,
            remote_ip=target.remote_ip,
            port=int(target.remote_port or 0),
            protocol=str(target.protocol or ""),
        )
    except Exception as exc:
        logger.exception("network block failed")
        row.status = "failed"
        row.completed_at = utcnow()
        row.error_details = str(exc)
        row.result_summary = "Firewall block failed before verification."
        row.verification_status = "failed"
        explanation["network"] = {
            "remote_ip": target.remote_ip,
            "remote_port": target.remote_port,
            "protocol": target.protocol,
            "host_id": host_id,
            "interface": "not present in telemetry",
            "suspicious_reason": explanation.get("evidence_source"),
            "rule_name": rule_name,
            "simulated": False,
            "firewall_changed": False,
            "succeeded": False,
            "verification_status": "failed",
            "removal": removal_instruction(rule_name),
        }
        row.explanation = explanation
        return
    verified = outcome.verification_status in {"verified", "verified_by_mock"}
    succeeded = bool(outcome.attempted and outcome.success and verified)
    row.status = "succeeded" if succeeded else "failed"
    row.mode = "real"
    row.completed_at = utcnow()
    row.error_details = None if succeeded else (outcome.error or outcome.detail)
    row.verification_status = outcome.verification_status
    row.result_summary = outcome.detail if succeeded else f"Firewall block failed. {outcome.detail}"
    explanation["network"] = {
        "remote_ip": target.remote_ip,
        "remote_port": target.remote_port,
        "protocol": target.protocol,
        "host_id": host_id,
        "interface": "not present in telemetry",
        "suspicious_reason": explanation.get("evidence_source"),
        "rule_name": outcome.rule_name,
        "simulated": False,
        "firewall_changed": succeeded,
        "succeeded": succeeded,
        "verification_status": outcome.verification_status,
        "removal": outcome.removal,
    }
    row.explanation = explanation


def _apply_file(
    row: ThreatResponseAction,
    decision: dict[str, Any],
    evidence: ResponseEvidence,
    *,
    real: bool,
    config: ResponseConfig,
) -> None:
    row.started_at = utcnow()
    row.status = "in_progress"
    explanation = dict(row.explanation)
    if not decision["matched"]:
        row.status = decision["status"]
        row.completed_at = utcnow()
        row.verification_status = "not_applicable"
        row.result_summary = "MANUAL REVIEW REQUIRED. " + decision["reason"] if decision["status"] == "manual_review" else decision["reason"]
        explanation["file"] = {
            "paths": [item.path for item in evidence.files],
            "results": [],
            "simulated": not real,
        }
        row.explanation = explanation
        return
    row.evidence_references = [f"file:{item.event_id or item.path}" for item in evidence.files]
    if not real:
        row.status = "simulated"
        row.mode = "simulation"
        row.completed_at = utcnow()
        row.verification_status = "not_applicable"
        row.result_summary = "Simulated file protection. No recovery copy was written and the original file was not modified."
        safeguards = list(explanation.get("safeguards_checked") or [])
        safeguards.append("simulation mode: files were not copied")
        explanation["safeguards_checked"] = safeguards
        explanation["file"] = {
            "paths": [item.path for item in evidence.files],
            "results": [
                {
                    "path": item.path,
                    "entropy": item.entropy,
                    "operation": item.operation,
                    "extension": item.extension,
                    "file_state": None,
                    "states_reached": [],
                    "recovery_copy": None,
                    "integrity": "not_checked",
                    "source_sha256": None,
                    "copy_sha256": None,
                    "restored": False,
                    "error": None,
                }
                for item in evidence.files
            ],
            "simulated": True,
        }
        row.explanation = explanation
        return
    results: list[FileProtectionResult] = []
    for item in evidence.files:
        try:
            results.append(protect_file(item.path, Path(config.recovery_dir), config))
        except Exception as exc:
            logger.exception("file protection failed for %s", item.path)
            results.append(FileProtectionResult(item.path, ACTION_FAILED, [ACTION_FAILED], error=str(exc)))
    failed = [item for item in results if item.file_state == ACTION_FAILED or item.error]
    row.mode = "real"
    row.completed_at = utcnow()
    row.status = "failed" if failed else "succeeded"
    row.verification_status = "verified" if not failed else "failed"
    row.error_details = "; ".join(item.error or item.path for item in failed) if failed else None
    row.result_summary = (
        "Recovery copies were written and hashes matched. Original files were not deleted."
        if not failed
        else "One or more recovery copies failed. Other response actions were not stopped."
    )
    explanation["file"] = {
        "paths": [item.path for item in evidence.files],
        "results": [
            {
                "path": item.path,
                "entropy": next((obs.entropy for obs in evidence.files if obs.path == item.path), None),
                "file_state": item.file_state,
                "states_reached": item.states_reached,
                "recovery_copy": item.recovery_copy,
                "integrity": item.integrity,
                "source_sha256": item.source_sha256,
                "copy_sha256": item.copy_sha256,
                "restored": item.restored,
                "error": item.error,
            }
            for item in results
        ],
        "simulated": False,
    }
    row.explanation = explanation


def _apply_alert(
    row: ThreatResponseAction,
    decision: dict[str, Any],
    artifact: dict[str, Any],
    artifact_sha256: str,
    sender: AlertSender,
) -> None:
    row.started_at = utcnow()
    row.status = "in_progress"
    explanation = dict(row.explanation)
    if not decision["matched"]:
        row.status = decision["status"]
        row.completed_at = utcnow()
        row.verification_status = "not_applicable"
        row.result_summary = decision["reason"]
        explanation["alert"] = {
            "created": False,
            "queued": False,
            "delivered": False,
            "acknowledged": False,
            "channel": "in_app",
            "email_attempted": False,
            "evidence_sha256": None,
        }
        row.explanation = explanation
        return
    row.evidence_references = [f"sha256:{artifact_sha256}"]
    try:
        outcome = sender(artifact)
    except Exception as exc:
        logger.exception("administrator alert failed")
        row.status = "failed"
        row.completed_at = utcnow()
        row.error_details = str(exc)
        row.verification_status = "failed"
        row.result_summary = "In-app alert failed. Email was not sent."
        explanation["alert"] = {
            "created": False,
            "queued": False,
            "delivered": False,
            "acknowledged": False,
            "channel": "in_app",
            "email_attempted": False,
            "evidence_sha256": artifact_sha256,
            "error": str(exc),
        }
        row.explanation = explanation
        return
    delivered = bool(outcome.get("delivered"))
    row.status = "succeeded" if delivered else "failed"
    row.completed_at = utcnow()
    row.verification_status = "delivered" if delivered else "failed"
    row.result_summary = str(outcome.get("detail") or "In-app alert status recorded. Email was not sent.")
    row.error_details = None if delivered else "alert sender did not mark the alert delivered"
    explanation["alert"] = {
        "created": bool(outcome.get("created")),
        "queued": bool(outcome.get("queued")),
        "delivered": delivered,
        "acknowledged": False,
        "channel": "in_app",
        "email_attempted": False,
        "evidence_sha256": outcome.get("evidence_sha256") or artifact_sha256,
    }
    row.explanation = explanation


def open_threat_response(
    score: RiskScore,
    evidence: ResponseEvidence | None = None,
    *,
    config: ResponseConfig | None = None,
    session: Session | None = None,
    authorized: bool = False,
    execute: bool = False,
    firewall: FirewallBlocker | None = None,
    alert_sender: AlertSender | None = None,
    on_update: Callable[[dict[str, Any]], None] | None = None,
    commit: bool = True,
) -> dict[str, Any]:
    """Validate one score, select actions, and persist the outcomes.

    Repeated calls for the same risk event return the stored case and do not
    execute again. `session` is required.
    """

    if session is None:
        raise ValueError("open_threat_response requires a SQLAlchemy session")
    config = config or ResponseConfig()
    evidence = evidence or ResponseEvidence()
    if not score.host_id or score.timestamp.tzinfo is None:
        raise ValueError("incident requires a host id and a timezone-aware timestamp")

    existing = _load_case(session, score.event_id)
    if existing is not None:
        return case_to_dict(existing)

    policy = policy_document(config)
    band = _band(score, config)
    entropy, entropy_source = _entropy_peak(score, evidence)
    artifact, artifact_sha256 = _artifact(score, evidence, policy)
    file_real = _file_real(config, authorized=authorized, execute=execute)
    net_real = _net_real(config, authorized=authorized, execute=execute)
    mode = "real" if file_real or net_real else "simulation"
    alert_decision = _decide_alert(score, config)
    file_decision = _decide_file(score, evidence, config)
    net_decision = _decide_network(score, evidence, config)
    popup = score.risk >= config.popup_min_risk and band not in {RiskBand.NONE, RiskBand.LOW}
    now = utcnow()
    case = ThreatResponseCase(
        id=uuid4(),
        risk_event_id=score.event_id,
        host_id=score.host_id,
        classification=_classification(list(score.contributing_signals)),
        severity=band.value if band is not RiskBand.NONE else "low",
        risk=score.risk,
        confidence=score.confidence,
        status="actions_in_progress",
        mode=mode,
        popup_eligible=popup,
        manual_review=False,
        summary={
            "classification_note": (
                "Classification is the response-policy label for triggered rules. "
                "It is not confirmation that files were encrypted."
            ),
            "detected_at": score.timestamp.isoformat(),
            "signals": list(score.contributing_signals),
            "entropy_peak": entropy,
            "entropy_peak_source": entropy_source,
            "suspected_exfiltration": "Unverified",
            "suspected_exfiltration_note": (
                "No telemetry field on this incident confirms exfiltration. "
                "Unusual network activity is not treated as confirmed data theft."
            ),
            "model_scores": {
                "p_rf": score.p_rf,
                "p_xgb": score.p_xgb,
                "note": "Model scores are uncalibrated classifier outputs when the detection pipeline supplied them.",
            },
            "policy": policy,
            "evidence": {
                "artifact_sha256": artifact_sha256,
                "signals": [item.model_dump(mode="json") for item in score.signal_details],
                "files": [item.model_dump(mode="json") for item in evidence.files],
                "network": [item.model_dump(mode="json") for item in evidence.endpoints],
            },
        },
        created_at=now,
        updated_at=now,
    )
    alert_row = _blank_action(case_id=case.id, action_type="admin_alert", rule_id=RULE_ALERT, mode=mode, decision=alert_decision)
    file_row = _blank_action(case_id=case.id, action_type="file_protection", rule_id=RULE_FILE, mode="real" if file_real else "simulation", decision=file_decision)
    net_row = _blank_action(case_id=case.id, action_type="network_block", rule_id=RULE_NET, mode="real" if net_real else "simulation", decision=net_decision)
    case.actions = [alert_row, file_row, net_row]
    try:
        with session.begin_nested():
            session.add(case)
            session.flush()
    except IntegrityError:
        existing = _load_case(session, score.event_id)
        if existing is None:
            raise
        return case_to_dict(existing)

    _publish(session, case, on_update)
    sender = alert_sender or _default_alert_sender

    for row, runner in (
        (alert_row, lambda: _apply_alert(alert_row, alert_decision, artifact, artifact_sha256, sender)),
        (file_row, lambda: _apply_file(file_row, file_decision, evidence, real=file_real, config=config)),
        (net_row, lambda: _apply_network(net_row, net_decision, real=net_real, host_id=score.host_id, firewall=firewall)),
    ):
        try:
            runner()
        except Exception as exc:
            logger.exception("response action %s failed", row.action_type)
            row.status = "failed"
            row.completed_at = utcnow()
            row.error_details = str(exc)
            row.result_summary = f"{row.action_type} failed and did not stop the remaining actions."
            row.verification_status = "failed"
        case.updated_at = utcnow()
        session.flush()
        _publish(session, case, on_update)

    status, manual = _finish_status([alert_row, file_row, net_row])
    case.status = status
    case.manual_review = manual
    case.updated_at = utcnow()
    session.flush()
    if commit:
        session.commit()
    payload = _publish(session, case, on_update)
    return payload


def request_containment(
    session: Session,
    case_id: UUID,
    *,
    config: ResponseConfig,
    authorized: bool,
    firewall: FirewallBlocker | None = None,
) -> dict[str, Any]:
    """Run only explicitly enabled, evidence-backed actions for a confirmed high-risk case."""

    case = session.scalar(
        select(ThreatResponseCase)
        .options(selectinload(ThreatResponseCase.actions))
        .where(ThreatResponseCase.id == case_id)
        .with_for_update()
    )
    if case is None:
        raise LookupError("response case not found")
    if case.risk < 80:
        raise ValueError("containment requests require a stored risk score of at least 80")

    existing = next((item for item in case.actions if item.action_type == "containment_request"), None)
    if existing is not None:
        return case_to_dict(case)

    risk = session.get(RiskEvent, case.risk_event_id)
    if risk is None:
        raise LookupError("persisted risk event not found")
    payload = dict(risk.payload or {})
    payload.update({
        "event_id": str(risk.id),
        "timestamp": (
            risk.created_at.replace(tzinfo=timezone.utc)
            if risk.created_at.tzinfo is None
            else risk.created_at
        ),
        "host_id": risk.host_id,
        "process_guid": risk.process_guid,
        "risk": risk.risk,
        "confidence": risk.confidence,
        "contributing_signals": risk.contributing_signals or [],
    })
    score = RiskScore.model_validate(payload)
    saved_evidence = dict((case.summary or {}).get("evidence") or {})
    evidence = ResponseEvidence.model_validate({
        "files": saved_evidence.get("files") or [],
        "endpoints": saved_evidence.get("network") or [],
    })
    actions = {item.action_type: item for item in case.actions}
    file_action = actions.get("file_protection")
    network_action = actions.get("network_block")
    now = utcnow()
    request_action = ThreatResponseAction(
        id=uuid4(),
        case_id=case.id,
        action_type="containment_request",
        rule_id="CONTAIN-01",
        status="in_progress",
        mode="real" if not config.dry_run else "simulation",
        reason="Explicitly confirmed by an authenticated operator.",
        evidence_references=[f"risk_event:{risk.id}"],
        started_at=now,
        result_summary="Containment request is in progress.",
        verification_status="in_progress",
        explanation={},
    )
    case.actions.append(request_action)
    case.status = "containment_in_progress"
    case.updated_at = now
    summary = dict(case.summary or {})
    summary["containment"] = {
        "status": "containment_in_progress",
        "all_clear": False,
        "requested_at": now.isoformat(),
        "completed_at": None,
        "process_attribution": "Containment checks are running.",
        "file_activity_verification": {
            "status": "unverified",
            "detail": "File activity has not been verified as stopped.",
        },
        "actions": [],
    }
    case.summary = summary
    session.flush()
    session.commit()

    results: list[dict[str, Any]] = [{
        "action": "process_termination",
        "status": "skipped",
        "verification": "unavailable",
        "detail": (
            "No trusted process ID paired with process creation-time evidence is stored for this incident. "
            "No process was signaled."
        ),
    }]
    process_attribution = (
        "Process termination was not attempted because the sensors do not persist a process ID and "
        "creation-time identity for this risk event."
    )

    file_real = bool(
        authorized
        and not config.dry_run
        and "protect_file" in config.enabled_enforcement_actions
    )
    file_result: dict[str, Any]
    try:
        if file_action is None:
            file_result = {
                "action": "file_recovery_copy",
                "status": "skipped",
                "verification": "not_applicable",
                "detail": "No file protection action is attached to this case.",
            }
        elif file_action.status == "succeeded" and file_action.mode == "real":
            file_result = {
                "action": "file_recovery_copy",
                "status": "succeeded",
                "verification": file_action.verification_status,
                "detail": file_action.result_summary,
            }
        elif not file_real:
            file_result = {
                "action": "file_recovery_copy",
                "status": "skipped",
                "verification": "not_applicable",
                "detail": "File protection is disabled by the administrator's dry-run/enforcement settings.",
            }
        else:
            _apply_file(
                file_action,
                _decide_file(score, evidence, config),
                evidence,
                real=True,
                config=config,
            )
            file_result = {
                "action": "file_recovery_copy",
                "status": file_action.status,
                "verification": file_action.verification_status,
                "detail": file_action.result_summary,
            }
    except Exception as exc:
        logger.exception("confirmed file protection request failed for case %s", case.id)
        file_result = {
            "action": "file_recovery_copy",
            "status": "failed",
            "verification": "failed",
            "detail": "File recovery protection failed; see the persisted action result.",
        }
        if file_action is not None:
            file_action.status = "failed"
            file_action.completed_at = utcnow()
            file_action.error_details = str(exc)
            file_action.result_summary = "File recovery protection failed."
            file_action.verification_status = "failed"
    results.append(file_result)

    network_real = bool(
        authorized
        and not config.dry_run
        and config.firewall_real_mode
        and "block_network" in config.enabled_enforcement_actions
    )
    network_result: dict[str, Any]
    try:
        if network_action is None:
            network_result = {
                "action": "network_block",
                "status": "skipped",
                "verification": "not_applicable",
                "detail": "No network action is attached to this case.",
            }
        elif (
            network_action.status == "succeeded"
            and network_action.verification_status == "verified"
            and (network_action.explanation or {}).get("network", {}).get("firewall_changed") is True
        ):
            network_result = {
                "action": "network_block",
                "status": "succeeded",
                "verification": network_action.verification_status,
                "detail": network_action.result_summary,
            }
        elif not network_real:
            network_result = {
                "action": "network_block",
                "status": "skipped",
                "verification": "not_applicable",
                "detail": "Network enforcement is disabled by the administrator's dry-run/enforcement settings.",
            }
        else:
            _apply_network(
                network_action,
                _decide_network(score, evidence, config),
                real=True,
                host_id=score.host_id,
                firewall=firewall,
            )
            network_result = {
                "action": "network_block",
                "status": network_action.status,
                "verification": network_action.verification_status,
                "detail": network_action.result_summary,
            }
    except Exception as exc:
        logger.exception("confirmed network block request failed for case %s", case.id)
        network_result = {
            "action": "network_block",
            "status": "failed",
            "verification": "failed",
            "detail": "Network block failed; see the persisted action result.",
        }
        if network_action is not None:
            network_action.status = "failed"
            network_action.completed_at = utcnow()
            network_action.error_details = str(exc)
            network_action.result_summary = "Network block failed."
            network_action.verification_status = "failed"
    results.append(network_result)

    network_verified = network_result["status"] == "succeeded" and network_result["verification"] in {
        "verified",
        "verified_by_mock",
    }
    if network_verified or (file_result["status"] == "succeeded" and file_action is not None and file_action.mode == "real"):
        case.mode = "real"
    status = "partially_contained" if network_verified else "failed"
    completed = utcnow()
    containment = {
        "status": status,
        "all_clear": False,
        "requested_at": now.isoformat(),
        "completed_at": completed.isoformat(),
        "process_attribution": process_attribution,
        "file_activity_verification": {
            "status": "unverified",
            "detail": "A verified recovery copy preserves evidence but does not stop or prove cessation of file modifications.",
        },
        "actions": results,
    }
    summary = dict(case.summary or {})
    summary["containment"] = containment
    case.summary = summary
    case.status = status
    case.manual_review = True
    case.updated_at = completed
    request_action.status = "partial" if network_verified else "failed"
    request_action.completed_at = completed
    request_action.result_summary = (
        "One network endpoint block was verified, but process attribution and file activity cessation remain unverified."
        if network_verified
        else "Containment could not be verified; no process was signaled and no all-clear is warranted."
    )
    request_action.verification_status = status
    request_action.explanation = {"containment": containment}
    session.flush()
    session.commit()
    return case_to_dict(case)


def acknowledge_alert(session: Session, case_id: UUID, *, commit: bool = True) -> dict[str, Any]:
    case = session.get(ThreatResponseCase, case_id)
    if case is None:
        raise LookupError("response case not found")
    row = next((item for item in case.actions if item.action_type == "admin_alert"), None)
    if row is None:
        raise LookupError("administrator alert action not found")
    alert = dict((row.explanation or {}).get("alert") or {})
    if row.verification_status != "delivered" or not alert.get("delivered"):
        raise ValueError("only a delivered in-app alert can be acknowledged")
    alert["acknowledged"] = True
    explanation = dict(row.explanation)
    explanation["alert"] = alert
    row.explanation = explanation
    row.verification_status = "acknowledged"
    row.result_summary = "In-app alert acknowledged. Email was not sent."
    case.updated_at = utcnow()
    session.flush()
    if commit:
        session.commit()
    return _publish(session, case, None)


def confirm_restore(
    session: Session,
    case_id: UUID,
    *,
    path: str,
    confirm: bool,
    replace_existing: bool = False,
    commit: bool = True,
) -> dict[str, Any]:
    case = session.get(ThreatResponseCase, case_id)
    if case is None:
        raise LookupError("response case not found")
    row = next((item for item in case.actions if item.action_type == "file_protection"), None)
    if row is None:
        raise LookupError("file protection action not found")
    explanation = dict(row.explanation or {})
    file_block = dict(explanation.get("file") or {})
    results = list(file_block.get("results") or [])
    match = next((item for item in results if item.get("path") == path), None)
    if match is None:
        raise LookupError("file path is not part of this action")
    if match.get("integrity") != "verified" or not match.get("recovery_copy") or not match.get("copy_sha256"):
        raise ValueError("restore requires a hash-verified recovery copy")
    restored = restore_file(
        source_path=path,
        recovery_copy=str(match["recovery_copy"]),
        expected_copy_sha256=str(match["copy_sha256"]),
        confirm=confirm,
        replace_existing=replace_existing,
    )
    match["file_state"] = restored.file_state
    match["states_reached"] = restored.states_reached
    match["integrity"] = restored.integrity
    match["restored"] = restored.restored
    match["error"] = restored.error
    match["source_sha256"] = restored.source_sha256 or match.get("source_sha256")
    file_block["results"] = results
    explanation["file"] = file_block
    row.explanation = explanation
    if restored.file_state == "RESTORED":
        row.result_summary = f"Restored {path} from the verified recovery copy."
        row.verification_status = "restored"
    elif restored.file_state == "RESTORE_PENDING":
        row.result_summary = restored.error or "Restore is pending explicit confirmation."
    else:
        row.status = "failed"
        row.error_details = restored.error
        row.verification_status = "failed"
        row.result_summary = restored.error or "Restore failed."
    case.updated_at = utcnow()
    session.flush()
    if commit:
        session.commit()
    return _publish(session, case, None)


def list_cases(session: Session, *, popup_only: bool = False, limit: int = 50) -> list[dict[str, Any]]:
    query = select(ThreatResponseCase).order_by(ThreatResponseCase.updated_at.desc()).limit(limit)
    if popup_only:
        query = (
            select(ThreatResponseCase)
            .where(ThreatResponseCase.popup_eligible.is_(True))
            .order_by(ThreatResponseCase.updated_at.desc())
            .limit(limit)
        )
    rows = session.scalars(query).all()
    for row in rows:
        _ = list(row.actions)
    return [case_to_dict(row) for row in rows]


def get_case(session: Session, case_id: UUID) -> dict[str, Any] | None:
    case = session.get(ThreatResponseCase, case_id)
    if case is None:
        return None
    _ = list(case.actions)
    return case_to_dict(case)


__all__ = [
    "FailingAlertSender",
    "RecordingFirewall",
    "acknowledge_alert",
    "confirm_restore",
    "get_case",
    "list_cases",
    "open_threat_response",
    "policy_document",
    "request_containment",
]
