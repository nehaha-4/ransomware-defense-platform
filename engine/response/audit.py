"""Persist response decisions. Never claims success without executor proof."""

from __future__ import annotations

from sqlalchemy.orm import Session

from engine.response.types import ResponseDecision
from services.api.app.db.models import ActionAudit


def persist_decision(session: Session, decision: ResponseDecision, *, issued_by: str) -> ActionAudit:
    row = ActionAudit(
        command_id=decision.event_id,
        host_id=decision.host_id,
        action=decision.action.value,
        dry_run=decision.dry_run,
        success=bool(decision.executed and decision.success),
        detail=decision.model_dump_json(),
        issued_by=issued_by,
        created_at=decision.timestamp,
    )
    session.add(row)
    session.flush()
    return row
