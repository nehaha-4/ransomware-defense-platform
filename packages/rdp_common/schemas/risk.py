"""Risk scoring and incident draft contracts.

`risk` is an uncalibrated 0–100 evidence index, not a probability.
`confidence` measures independent-signal agreement and observability.
`p_rf` / `p_xgb` are optional model scores when inference evidence is supplied.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator

from rdp_common.enums import SCHEMA_VERSION, IncidentStatus
from rdp_common.time import utcnow


class ContributingSignal(BaseModel):
    """Explainable evidence item. Values must come from supplied features or ML scores."""

    signal: str = Field(min_length=1)
    source: str = Field(min_length=1)
    evidence: str = Field(min_length=1)
    weight: float = Field(ge=0.0)
    triggered: bool = True
    details: dict[str, Any] = Field(default_factory=dict)


ContributingSignal = ContributingSignal


class RiskScore(BaseModel):
    schema_version: str = SCHEMA_VERSION
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=utcnow)
    host_id: str = Field(min_length=1)
    process_guid: str | None = None
    risk: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    contributing_signals: list[str] = Field(default_factory=list)
    signal_details: list[ContributingSignal] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    explanation: str = ""
    p_rf: float | None = Field(default=None, ge=0.0, le=1.0)
    p_xgb: float | None = Field(default=None, ge=0.0, le=1.0)
    model_info: dict[str, str] = Field(default_factory=dict)
    source_event_ids: list[UUID] = Field(default_factory=list)
    scoring_version: str = "risk-v1"

    @field_validator("schema_version")
    @classmethod
    def _known_version(cls, value: str) -> str:
        if value != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version {value!r}")
        return value

    @field_validator("timestamp")
    @classmethod
    def _require_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value


class IncidentDraft(BaseModel):
    schema_version: str = SCHEMA_VERSION
    incident_id: UUID = Field(default_factory=uuid4)
    host_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    status: IncidentStatus = IncidentStatus.OPEN
    risk_event_ids: list[UUID] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    notes: str | None = None

    @field_validator("schema_version")
    @classmethod
    def _known_version(cls, value: str) -> str:
        if value != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version {value!r}")
        return value
