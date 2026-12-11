"""Assemble incident evidence from stored observations. Missing sensors stay missing."""

from __future__ import annotations

from datetime import timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from engine.monitoring.fs.history import file_event_dict
from engine.monitoring.net.anomalies import traffic_assessment
from engine.monitoring.net.history import network_event_dict
from engine.response.center import case_to_dict
from services.api.app.db.models import FileEntropyEvent, NetworkObservation, RiskEvent, ThreatResponseCase

WINDOW = timedelta(minutes=10)


def _severity(risk: int) -> str:
    if risk >= 75:
        return "critical"
    if risk >= 50:
        return "high"
    if risk >= 25:
        return "medium"
    return "low"


def assemble_incident(session: Session, risk_event_id: UUID) -> dict[str, object] | None:
    risk = session.get(RiskEvent, risk_event_id)
    if risk is None:
        return None
    payload = risk.payload or {}
    start = risk.created_at - WINDOW
    end = risk.created_at + WINDOW
    files = list(
        session.scalars(
            select(FileEntropyEvent)
            .where(
                FileEntropyEvent.host_id == risk.host_id,
                FileEntropyEvent.observed_at >= start,
                FileEntropyEvent.observed_at <= end,
            )
            .order_by(FileEntropyEvent.observed_at.asc())
        ).all()
    )
    network = list(
        session.scalars(
            select(NetworkObservation)
            .where(
                NetworkObservation.host_id == risk.host_id,
                NetworkObservation.observed_at >= start,
                NetworkObservation.observed_at <= end,
            )
            .order_by(NetworkObservation.observed_at.asc())
        ).all()
    )
    response = session.scalar(select(ThreatResponseCase).where(ThreatResponseCase.risk_event_id == risk.id))
    if response is not None:
        _ = list(response.actions)
    severity = _severity(risk.risk)
    process_guid = risk.process_guid
    pids = sorted({row.pid for row in network if row.pid is not None})
    names = sorted({row.process_name for row in network if row.process_name})
    bytes_sent_values = [row.bytes_sent for row in network if row.bytes_sent is not None]
    measured_bytes = sum(bytes_sent_values) if bytes_sent_values else None
    rewrites = sum(1 for row in files if row.operation in {"write", "rename", "create"})
    assessment = traffic_assessment(
        file_rewrite_count=rewrites,
        connection_count=len(network),
        bytes_sent=measured_bytes,
    )
    timeline: list[dict[str, object]] = []
    for row in files:
        timeline.append(
            {
                "timestamp": row.observed_at.isoformat(),
                "kind": "file",
                "provenance": "observed",
                "summary": f"{row.operation} {row.path}",
            }
        )
    for row in network:
        timeline.append(
            {
                "timestamp": row.observed_at.isoformat(),
                "kind": "network",
                "provenance": "observed",
                "summary": f"{row.protocol} {row.local_addr}:{row.local_port} -> {row.remote_addr or 'no remote'}",
            }
        )
    timeline.append(
        {
            "timestamp": risk.created_at.isoformat(),
            "kind": "detection",
            "provenance": "derived",
            "summary": f"risk index {risk.risk} ({severity}) from scoring model risk-v1",
        }
    )
    if response is not None:
        for action in response.actions:
            when = action.completed_at or action.started_at or response.created_at
            timeline.append(
                {
                    "timestamp": when.isoformat(),
                    "kind": "response",
                    "provenance": "derived",
                    "summary": f"{action.action_type} {action.status}: {action.result_summary}",
                }
            )
    timeline.sort(key=lambda item: str(item["timestamp"]))
    return {
        "incident_id": str(risk.id),
        "severity": severity,
        "detail_level": "full" if severity in {"high", "critical"} else "compact",
        "risk_score": risk.risk,
        "risk_scale": "0-100 uncalibrated evidence index (risk-v1), not a probability and not file entropy",
        "detected_at": risk.created_at.isoformat(),
        "host_id": risk.host_id,
        "status": "open",
        "detection_source": "risk score persisted by the detection pipeline",
        "model_scores": {"p_rf": payload.get("p_rf"), "p_xgb": payload.get("p_xgb")},
        "rules": risk.contributing_signals or [],
        "signal_details": payload.get("signal_details") or [],
        "severity_reason": (
            f"Configured bands map this evidence index to {severity}: "
            "low 0-24, medium 25-49, high 50-74, critical 75-100."
        ),
        "process": {
            "process_guid": process_guid,
            "pids": pids,
            "names": names,
            "executable_path": None,
            "command_line": None,
            "parent_pid": None,
            "reputation": None,
            "unavailable": [
                "Command line, parent PID, executable path, and reputation are not collected by the current sensors.",
                "Filesystem events do not include a PID.",
                "A process name is shown only when a correlated socket observation included one.",
            ]
            if not names
            else [
                "Command line, parent PID, executable path, and reputation are not collected by the current sensors."
            ],
        },
        "files": [file_event_dict(row) for row in files],
        "network": [network_event_dict(row) for row in network],
        "network_assessment": assessment,
        "response": None if response is None else case_to_dict(response),
        "timeline": timeline,
        "correlation_note": (
            "File and network rows are observations from the same host inside a 10-minute window "
            "around the risk timestamp. The window is not proof that one process caused both."
        ),
    }
