"""Typed intermediate results for Slice 7. Not production detections."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field

PlaneName = Literal["filesystem", "host", "network", "ml"]


class MlEvidence(BaseModel):
    """Caller-supplied inference scores. This slice does not run models."""

    p_rf: float | None = Field(default=None, ge=0.0, le=1.0)
    p_xgb: float | None = Field(default=None, ge=0.0, le=1.0)
    rf_model_id: str | None = None
    xgb_model_id: str | None = None
    feature_schema_version: str | None = None
    origin: str = "unspecified"


@dataclass(frozen=True)
class RuleResult:
    rule_id: str
    plane: PlaneName
    triggered: bool
    severity: str
    points: int
    evidence: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class CorrelationResult:
    active_planes: tuple[PlaneName, ...]
    plane_count: int
    bonus: int
    explanation: str
