from __future__ import annotations

from typing import Any
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import joinedload

from services.api.app.settings import get_settings
from services.api.app.db.session import create_db_engine, session_factory
from services.api.app.db.models import RiskEvent, Incident

router = APIRouter(prefix="/api")


class DetectionOut(BaseModel):
    id: str
    severity: str | None = None
    timestamp: str | None = None
    source: str | None = None
    entropy: float | None = None
    ml_prediction: str | None = None
    confidence: float | None = None
    classification: str | None = None
    status: str | None = None
    risk: int | None = None
    contributing_signals: list[str] = []


@router.get("/detections", response_model=list[DetectionOut])
def get_detections(limit: int = 50) -> list[DetectionOut]:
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
            out: list[DetectionOut] = []
            for r in rows:
                payload = r.payload or {}
                incident_status = None
                if getattr(r, "incident", None):
                    incident_status = getattr(r.incident, "status", None)
                out.append(
                    DetectionOut(
                        id=str(r.id),
                        severity=None,
                        timestamp=r.created_at.isoformat() if r.created_at else None,
                        source=r.host_id,
                        entropy=payload.get("entropy"),
                        ml_prediction=payload.get("ml_prediction") or payload.get("ml", {}).get("prediction") if payload else None,
                        confidence=float(r.confidence) if r.confidence is not None else None,
                        classification=payload.get("classification"),
                        status=incident_status,
                        risk=r.risk,
                        contributing_signals=list(r.contributing_signals or []),
                    )
                )
            return out
    except Exception:  # structured JSON error via services.api.app.errors
        raise
