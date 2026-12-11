"""Map a RiskScore onto proposed actions. Risk is never permission."""

from __future__ import annotations

from enum import StrEnum

from engine.response.actions import action_class_for
from engine.response.types import ActionClass, ResponseAction
from rdp_common.schemas.risk import RiskScore
from rdp_common.settings import ResponseConfig


class RiskBand(StrEnum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def risk_band(risk: int, config: ResponseConfig) -> RiskBand:
    if risk < 0:
        return RiskBand.NONE
    if risk < config.thresholds.medium:
        return RiskBand.LOW
    if risk < config.thresholds.high:
        return RiskBand.MEDIUM
    if risk < config.thresholds.critical:
        return RiskBand.HIGH
    return RiskBand.CRITICAL


def propose_actions(score: RiskScore, config: ResponseConfig) -> tuple[RiskBand, tuple[ResponseAction, ...]]:
    """Deterministic action list for one score. No execution."""

    band = risk_band(score.risk, config)
    if band in {RiskBand.NONE, RiskBand.LOW}:
        proposed = (ResponseAction.LOG_ONLY,)
    elif band is RiskBand.MEDIUM:
        proposed = (
            ResponseAction.INVESTIGATE_PROCESS,
            ResponseAction.REVIEW_FILE_ACTIVITY,
        )
    elif band is RiskBand.HIGH:
        proposed = (
            ResponseAction.INVESTIGATE_PROCESS,
            ResponseAction.REVIEW_FILE_ACTIVITY,
            ResponseAction.COLLECT_ADDITIONAL_EVIDENCE,
        )
    else:
        proposed = (
            ResponseAction.INVESTIGATE_PROCESS,
            ResponseAction.REVIEW_FILE_ACTIVITY,
            ResponseAction.COLLECT_ADDITIONAL_EVIDENCE,
            ResponseAction.TERMINATE_PROCESS,
            ResponseAction.QUARANTINE_FILE,
            ResponseAction.ISOLATE_HOST,
        )
    allowed = {item for item in proposed if item.value in config.allowed_actions or not config.allowed_actions}
    ordered = tuple(item for item in proposed if item in allowed)
    return band, ordered


def describe_proposal(action: ResponseAction) -> str:
    kind = action_class_for(action)
    if kind is ActionClass.ADVISORY:
        return f"{action.value} is advisory only"
    if kind is ActionClass.UNAVAILABLE:
        return f"{action.value} is unavailable on this platform"
    return f"{action.value} is eligible only with explicit authorization"
