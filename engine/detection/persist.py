"""Postgres persistence for RiskScore rows using the existing risk_events table."""

from __future__ import annotations

import logging

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from rdp_common.schemas.risk import RiskScore
from services.api.app.db.models import RiskEvent

logger = logging.getLogger(__name__)

def persist_risk_score(session: Session, score: RiskScore) -> tuple[RiskEvent, bool]:
    existing = session.get(RiskEvent, score.event_id)
    if existing is not None:
        logger.info("risk score already persisted event_id=%s", score.event_id)
        return existing, False

    row = RiskEvent(
        id=score.event_id,
        host_id=score.host_id,
        process_guid=score.process_guid,
        risk=score.risk,
        confidence=score.confidence,
        contributing_signals=score.contributing_signals,
        payload=score.model_dump(mode="json"),
        created_at=score.timestamp,
    )
    session.add(row)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        existing = session.get(RiskEvent, score.event_id)
        if existing is None:
            raise
        logger.info("risk score already persisted event_id=%s", score.event_id)
        return existing, False
    return row, True
