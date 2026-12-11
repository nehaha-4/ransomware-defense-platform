"""Evaluate a RiskScore into audited response decisions. Default is dry-run."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy.orm import Session

from engine.bus import RedisStreamBus
from engine.response.actions import action_class_for
from engine.response.audit import persist_decision
from engine.response.executor import FileQuarantiner, ProcessKiller, execute_action
from engine.response.policy import propose_actions
from engine.response.safeguards import (
    DuplicateGuard,
    ProcessLookup,
    check_action_allowed,
    effective_dry_run,
)
from engine.response.types import ActionClass, DecisionStatus, ResponseAction, ResponseDecision
from rdp_common.schemas.risk import RiskScore
from rdp_common.settings import AppConfig, ResponseConfig, load_config


def _build_decision(
    score: RiskScore,
    action: ResponseAction,
    *,
    target: str | None,
    authorized: bool,
    dry_run: bool,
    status: DecisionStatus,
    executed: bool,
    success: bool,
    reason: str | None,
    detail: str,
    extras: dict[str, str] | None = None,
) -> ResponseDecision:
    return ResponseDecision(
        host_id=score.host_id,
        risk_event_id=score.event_id,
        risk=score.risk,
        confidence=score.confidence,
        action=action,
        action_class=action_class_for(action),
        target=target,
        decision=status,
        authorized=authorized,
        dry_run=dry_run,
        executed=executed,
        success=success,
        refusal_reason=reason,
        contributing_signals=list(score.contributing_signals),
        detail=detail,
        extras=extras or {},
    )


def evaluate_response(
    score: RiskScore,
    *,
    action: ResponseAction | None = None,
    target: str | None = None,
    authorized: bool = False,
    execute: bool = False,
    dry_run: bool | None = None,
    config: AppConfig | ResponseConfig | None = None,
    bus: RedisStreamBus | None = None,
    session: Session | None = None,
    process_lookup: ProcessLookup | None = None,
    process_killer: ProcessKiller | None = None,
    file_quarantiner: FileQuarantiner | None = None,
    issued_by: str = "response-cli",
    persist: bool = False,
    publish: bool = False,
    duplicate_guard: DuplicateGuard | None = None,
) -> list[ResponseDecision]:
    """Policy → safeguards → optional execute → audit. Never implied authorization."""

    if isinstance(config, ResponseConfig):
        response_cfg = config
        audit_stream = response_cfg.audit_stream
        quarantine_dir = Path(response_cfg.quarantine_dir)
    else:
        app = config or load_config()
        response_cfg = app.response
        audit_stream = app.streams.response_events
        quarantine_dir = Path(response_cfg.quarantine_dir)

    request_dry_run = True if dry_run is None else dry_run
    dry = effective_dry_run(response_cfg, request_dry_run=request_dry_run, execute=execute)
    band, proposed = propose_actions(score, response_cfg)
    selected = (action,) if action is not None else proposed
    guard = duplicate_guard or DuplicateGuard()
    decisions: list[ResponseDecision] = []

    for item in selected:
        item_target = target
        if item is ResponseAction.ISOLATE_HOST:
            item_target = score.host_id
        if item is ResponseAction.LOG_ONLY:
            item_target = item_target or score.host_id

        if action is not None and item not in proposed and item is not ResponseAction.LOG_ONLY:
            decisions.append(
                _build_decision(
                    score,
                    item,
                    target=item_target,
                    authorized=authorized,
                    dry_run=dry,
                    status=DecisionStatus.REFUSED,
                    executed=False,
                    success=False,
                    reason=f"{item.value} is not proposed for risk band {band.value}",
                    detail=f"policy band={band.value}",
                )
            )
            continue

        verdict = check_action_allowed(
            item,
            response_cfg,
            authorized=authorized,
            execute=execute,
            request_dry_run=request_dry_run,
            target=item_target,
            process_lookup=process_lookup,
            duplicate_guard=guard,
            risk_event_id=str(score.event_id),
        )

        if not verdict.allowed:
            status = (
                DecisionStatus.UNAVAILABLE
                if action_class_for(item) is ActionClass.UNAVAILABLE
                else DecisionStatus.REFUSED
            )
            decisions.append(
                _build_decision(
                    score,
                    item,
                    target=item_target,
                    authorized=authorized,
                    dry_run=verdict.dry_run,
                    status=status,
                    executed=False,
                    success=False,
                    reason=verdict.reason,
                    detail=verdict.reason,
                )
            )
            continue

        if action_class_for(item) is ActionClass.ADVISORY or verdict.dry_run:
            status = DecisionStatus.DRY_RUN if verdict.dry_run else DecisionStatus.PROPOSED
            decisions.append(
                _build_decision(
                    score,
                    item,
                    target=item_target,
                    authorized=authorized,
                    dry_run=verdict.dry_run,
                    status=status,
                    executed=False,
                    success=False,
                    reason=None,
                    detail=f"{item.value} recorded without host changes (band={band.value})",
                )
            )
            continue

        pending = _build_decision(
            score,
            item,
            target=item_target,
            authorized=authorized,
            dry_run=False,
            status=DecisionStatus.PROPOSED,
            executed=False,
            success=False,
            reason=None,
            detail="pending execution",
        )
        result = execute_action(
            pending,
            process_killer=process_killer,
            file_quarantiner=file_quarantiner,
            quarantine_dir=quarantine_dir,
        )
        success = bool(result.executed and result.success)
        decisions.append(
            _build_decision(
                score,
                item,
                target=item_target,
                authorized=authorized,
                dry_run=False,
                status=result.status,
                executed=result.executed,
                success=success,
                reason=None if success else result.detail,
                detail=result.detail,
                extras=result.extras,
            )
        )

    if persist:
        if session is None:
            raise ValueError("persist=True requires a SQLAlchemy session")
        for item in decisions:
            persist_decision(session, item, issued_by=issued_by)
    if publish:
        if bus is None:
            raise ValueError("publish=True requires a RedisStreamBus")
        for item in decisions:
            bus.publish_response_decision(item, stream=audit_stream)
    return decisions
