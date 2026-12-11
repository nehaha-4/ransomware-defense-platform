"""Typed response decisions. High risk is evidence, not authorization."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from rdp_common.enums import SCHEMA_VERSION
from rdp_common.time import utcnow


class ResponseAction(StrEnum):
    LOG_ONLY = "log_only"
    INVESTIGATE_PROCESS = "investigate_process"
    REVIEW_FILE_ACTIVITY = "review_file_activity"
    COLLECT_ADDITIONAL_EVIDENCE = "collect_additional_evidence"
    ISOLATE_HOST = "isolate_host"
    TERMINATE_PROCESS = "terminate_process"
    QUARANTINE_FILE = "quarantine_file"


class ActionClass(StrEnum):
    ADVISORY = "advisory"
    REQUIRES_AUTHORIZATION = "requires_authorization"
    UNAVAILABLE = "unavailable"


class DecisionStatus(StrEnum):
    SKIPPED = "skipped"
    PROPOSED = "proposed"
    DRY_RUN = "dry_run"
    REFUSED = "refused"
    UNAVAILABLE = "unavailable"
    EXECUTED = "executed"
    FAILED = "failed"


class ResponseDecision(BaseModel):
    schema_version: str = SCHEMA_VERSION
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=utcnow)
    host_id: str
    risk_event_id: UUID | None = None
    risk: int = Field(ge=0, le=100)
    confidence: float = Field(ge=0.0, le=1.0)
    action: ResponseAction
    action_class: ActionClass
    target: str | None = None
    decision: DecisionStatus
    authorized: bool = False
    dry_run: bool = True
    executed: bool = False
    success: bool = False
    refusal_reason: str | None = None
    contributing_signals: list[str] = Field(default_factory=list)
    detail: str = ""
    extras: dict[str, Any] = Field(default_factory=dict)
