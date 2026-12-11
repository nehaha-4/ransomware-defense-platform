from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy import select

from services.api.app.settings import get_settings
from services.api.app.db.session import create_db_engine, session_factory
from services.api.app.db.models import MlModel

router = APIRouter(prefix="/api")


class ModelOut(BaseModel):
    id: str
    name: str
    version: str
    artifact_path: str
    is_active: bool
    metrics: dict | None = None
    created_at: str | None = None


@router.get("/models", response_model=list[ModelOut])
def get_models(limit: int = 50) -> list[ModelOut]:
    settings = get_settings()
    engine = create_db_engine(settings)
    Session = session_factory(engine)
    try:
        with Session() as s:
            stmt = select(MlModel).order_by(MlModel.created_at.desc()).limit(limit)
            rows = s.execute(stmt).scalars().all()
            out: list[ModelOut] = []
            for r in rows:
                out.append(
                    ModelOut(
                        id=str(r.id),
                        name=r.name,
                        version=r.version,
                        artifact_path=r.artifact_path,
                        is_active=bool(r.is_active),
                        metrics=r.metrics,
                        created_at=r.created_at.isoformat() if r.created_at else None,
                    )
                )
            return out
    except Exception:  # structured JSON error via services.api.app.errors
        raise
