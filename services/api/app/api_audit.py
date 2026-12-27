from __future__ import annotations

import json
import re
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from services.api.app.settings import get_settings
from services.api.app.db.session import create_db_engine, session_factory
from services.api.app.db.models import ActionAudit, RiskEvent

router = APIRouter(prefix="/api")


def _severity_for(risk: int | None) -> str:
    """Map a risk score to its severity band. Risk is evidence, not probability."""
    if risk is None:
        return "info"
    if risk >= 75:
        return "critical"
    if risk >= 50:
        return "high"
    if risk >= 25:
        return "medium"
    return "low"


class AuditEventOut(BaseModel):
    id: str
    kind: str  # "detection" (risk_events row) or "response_decision" (action_audit row)
    event_type: str
    timestamp: str | None = None
    host_id: str
    process_guid: str | None = None
    risk: int | None = None
    confidence: float | None = None
    severity: str
    contributing_signals: list[str] = Field(default_factory=list)
    recommended_action: str | None = None
    action: str | None = None
    decision: str | None = None
    policy_result: str | None = None
    safeguard_result: str | None = None
    execution_status: str | None = None
    executed: bool = False
    dry_run: bool | None = None
    success: bool | None = None
    explanation: str | None = None
    detail: str | None = None
    risk_event_id: str | None = None


class RiskEventOut(BaseModel):
    id: str
    timestamp: str | None = None
    host_id: str
    process_guid: str | None = None
    risk: int
    confidence: float
    contributing_signals: list[str]
    signal_details: list[dict[str, object]]
    explanation: str | None = None
    recommended_actions: list[str]
    classification: str | None = None
    status: str | None = None
    ml_prediction: str | None = None


class ResponseEventOut(BaseModel):
    id: str
    timestamp: str | None = None
    risk: int
    action: str
    recommendation: str
    policy_result: str
    safeguard_result: str
    execution_status: str
    explanation: str
    contributing_signals: list[str]
    signal_details: list[dict[str, object]]


def _actions(payload: dict) -> list[str]:
    """Recommended steps of a stored event. Versions before 2.8.3 wrote "Stop x.exe" even when the program was only a guess."""
    steps, guesses = [], []
    for action in (str(item) for item in (payload.get("recommended_actions") or [])):
        old = re.match(r"Stop (.+? \(PID \d+\)): .*this is a guess", action)
        if old:
            guesses.append(f"Check which program changed the files: not known for sure. {old.group(1)} was writing the most at that moment, which can be a coincidence")
        else:
            steps.append(action)
    return steps + guesses


@router.get("/audit-logs")
def get_audit_logs(limit: int = Query(100, ge=1, le=200)) -> dict[str, object]:
    """Unified live audit trail from existing persisted rows.

    Combines risk_events (detections) with action_audit (response decisions),
    newest first. No synthetic/demo records are ever created here.
    """
    settings = get_settings()
    engine = create_db_engine(settings)
    Session = session_factory(engine)
    try:
        with Session() as s:
            risk_rows = s.execute(
                select(RiskEvent).order_by(RiskEvent.created_at.desc()).limit(limit)
            ).scalars().all()
            audit_rows = s.execute(
                select(ActionAudit).order_by(ActionAudit.created_at.desc()).limit(limit)
            ).scalars().all()

            entries: list[tuple[datetime | None, AuditEventOut]] = []

            for row in risk_rows:
                payload = row.payload or {}
                actions = _actions(payload)
                entries.append((row.created_at, AuditEventOut(
                    id=str(row.id),
                    kind="detection",
                    event_type="risk_detected",
                    timestamp=row.created_at.isoformat() if row.created_at else None,
                    host_id=row.host_id,
                    process_guid=row.process_guid,
                    risk=row.risk,
                    confidence=row.confidence,
                    severity=_severity_for(row.risk),
                    contributing_signals=row.contributing_signals or [],
                    recommended_action=", ".join(actions) if actions else None,
                    action=None,
                    decision=None,
                    policy_result=None,
                    safeguard_result=None,
                    execution_status="not requested",
                    executed=False,
                    dry_run=None,
                    success=None,
                    explanation=payload.get("explanation"),
                    detail=None,
                    risk_event_id=str(row.id),
                )))

            for audit in audit_rows:
                decision_data: dict[str, object] = {}
                try:
                    parsed = json.loads(audit.detail or "{}")
                    if isinstance(parsed, dict):
                        decision_data = parsed
                except (TypeError, ValueError):
                    decision_data = {}

                action = str(decision_data.get("action") or audit.action)
                status = str(decision_data.get("decision") or "not recorded")
                reason = decision_data.get("refusal_reason") or decision_data.get("detail")
                executed = bool(decision_data.get("executed", False))
                success = bool(decision_data.get("success", False))
                dry_run = bool(decision_data.get("dry_run", audit.dry_run))
                decision_risk = decision_data.get("risk")
                risk_value = int(decision_risk) if isinstance(decision_risk, (int, float)) else None

                if executed and success:
                    execution_status = "executed successfully"
                    safeguard_result = "safeguards passed; action executed"
                    policy_result = f"policy allowed {action}"
                elif executed:
                    execution_status = "execution failed"
                    safeguard_result = "safeguards passed; executor reported failure"
                    policy_result = f"policy allowed {action}"
                elif dry_run:
                    execution_status = "dry-run only; not executed"
                    safeguard_result = "safeguards passed; dry-run mode (no host changes)"
                    policy_result = f"policy allowed {action} (dry-run)"
                elif status == "refused":
                    execution_status = "not executed"
                    safeguard_result = str(reason or "refused by safeguards")
                    policy_result = f"policy refused {action}"
                elif status == "unavailable":
                    execution_status = "not executed"
                    safeguard_result = str(reason or "executor unavailable")
                    policy_result = f"{action} unavailable"
                else:
                    execution_status = "not executed"
                    safeguard_result = "not evaluated" if status == "proposed" else str(reason or "not recorded")
                    policy_result = f"policy decision: {status}"

                signals_raw = decision_data.get("contributing_signals") or []
                signals = [str(signal) for signal in signals_raw] if isinstance(signals_raw, list) else []
                risk_event_id = decision_data.get("risk_event_id")

                entries.append((audit.created_at, AuditEventOut(
                    id=str(audit.id),
                    kind="response_decision",
                    event_type=action,
                    timestamp=audit.created_at.isoformat() if audit.created_at else None,
                    host_id=audit.host_id,
                    process_guid=str(decision_data["target"]) if decision_data.get("target") else None,
                    risk=risk_value,
                    confidence=float(decision_data["confidence"]) if isinstance(decision_data.get("confidence"), (int, float)) else None,
                    severity=_severity_for(risk_value),
                    contributing_signals=signals,
                    recommended_action=None,
                    action=action,
                    decision=status,
                    policy_result=policy_result,
                    safeguard_result=safeguard_result,
                    execution_status=execution_status,
                    executed=executed,
                    dry_run=dry_run,
                    success=bool(decision_data["success"]) if isinstance(decision_data.get("success"), bool) else None,
                    explanation=str(decision_data["detail"]) if decision_data.get("detail") else None,
                    detail=str(decision_data["refusal_reason"]) if decision_data.get("refusal_reason") else None,
                    risk_event_id=str(risk_event_id) if risk_event_id else None,
                )))

            epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
            entries.sort(key=lambda pair: pair[0] or epoch, reverse=True)
            items = [item for _, item in entries][:limit]
            return {"available": bool(items), "items": items}
    except Exception:  # structured JSON error via services.api.app.errors
        raise


@router.get("/risk/events")
def get_risk_events(limit: int = Query(50, ge=1, le=200)) -> dict[str, object]:
    settings = get_settings()
    engine = create_db_engine(settings)
    Session = session_factory(engine)
    try:
        with Session() as s:
            stmt = (
                select(RiskEvent)
                .options(joinedload(RiskEvent.incident))
                .order_by(RiskEvent.created_at.desc())
                .limit(limit)
            )
            rows = s.execute(stmt).scalars().all()
            items: list[RiskEventOut] = []
            for row in rows:
                payload = row.payload or {}
                actions = _actions(payload)
                ml_data = payload.get("ml")
                ml_prediction = payload.get("ml_prediction")
                if not isinstance(ml_prediction, str):
                    ml_prediction = ml_data.get("prediction") if isinstance(ml_data, dict) else None
                if not isinstance(ml_prediction, str):
                    ml_prediction = None
                items.append(
                    RiskEventOut(
                        id=str(row.id),
                        timestamp=row.created_at.isoformat() if row.created_at else None,
                        host_id=row.host_id,
                        process_guid=row.process_guid,
                        risk=row.risk,
                        confidence=row.confidence,
                        contributing_signals=row.contributing_signals or [],
                        signal_details=payload.get("signal_details") or [],
                        explanation=payload.get("explanation"),
                        recommended_actions=actions,
                        classification=payload.get("classification")
                        if isinstance(payload.get("classification"), str)
                        else None,
                        status=row.incident.status if row.incident else None,
                        ml_prediction=ml_prediction,
                    )
                )
            return {"available": bool(items), "items": items}
    except Exception:  # structured JSON error via services.api.app.errors
        raise


@router.get("/response/events")
def get_response_events(limit: int = Query(50, ge=1, le=200)) -> dict[str, object]:
    settings = get_settings()
    engine = create_db_engine(settings)
    Session = session_factory(engine)
    try:
        with Session() as s:
            risk_rows = s.execute(
                select(RiskEvent).order_by(RiskEvent.created_at.desc()).limit(limit)
            ).scalars().all()
            audit_rows = s.execute(
                select(ActionAudit).order_by(ActionAudit.created_at.desc()).limit(limit * 10)
            ).scalars().all()
            audits_by_risk_id: dict[str, list[dict[str, object]]] = {}
            for audit in audit_rows:
                try:
                    decision = json.loads(audit.detail or "{}")
                    risk_id = decision.get("risk_event_id")
                    if risk_id:
                        audits_by_risk_id.setdefault(str(risk_id), []).append(decision)
                except (TypeError, ValueError):
                    continue

            items: list[ResponseEventOut] = []
            for row in risk_rows:
                payload = row.payload or {}
                recommendations = _actions(payload)
                signal_details = payload.get("signal_details") or []
                decisions = audits_by_risk_id.get(str(row.id), [])
                if not decisions:
                    decisions = [{
                        "action": action,
                        "timestamp": row.created_at.isoformat() if row.created_at else None,
                        "policy_result": "recommended; policy execution not requested",
                        "safeguard_result": "not evaluated",
                        "execution_status": "not recorded",
                        "detail": "Recommendation only; no response decision has been recorded.",
                        "contributing_signals": row.contributing_signals or [],
                        "signal_details": signal_details,
                    } for action in recommendations or ["log_only"]]

                for decision in decisions:
                    action = str(decision.get("action") or "log_only")
                    status = str(decision.get("decision") or "not recorded")
                    reason = str(decision.get("refusal_reason") or decision.get("detail") or "")
                    policy_result = str(decision.get("policy_result") or (
                        "policy decision: " + status
                    ))
                    safeguard_result = str(decision.get("safeguard_result") or (
                        reason if status in {"refused", "unavailable"} else "safeguards not recorded"
                    ))
                    execution_status = str(decision.get("execution_status") or (
                        "executed successfully" if decision.get("executed") and decision.get("success")
                        else "not executed"
                    ))
                    items.append(ResponseEventOut(
                        id=str(decision.get("event_id") or row.id),
                        timestamp=decision.get("timestamp") or (row.created_at.isoformat() if row.created_at else None),
                        risk=row.risk,
                        action=action,
                        recommendation=action,
                        policy_result=policy_result,
                        safeguard_result=safeguard_result,
                        execution_status=execution_status,
                        explanation=str(decision.get("detail") or payload.get("explanation") or ""),
                        contributing_signals=decision.get("contributing_signals") or row.contributing_signals or [],
                        signal_details=decision.get("signal_details") or signal_details,
                    ))
            return {"available": bool(items), "items": items[:limit]}
    except Exception:  # structured JSON error via services.api.app.errors
        raise