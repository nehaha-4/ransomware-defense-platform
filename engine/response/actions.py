"""Action classification. Destructive work is never advisory."""

from __future__ import annotations

from engine.response.types import ActionClass, ResponseAction

ADVISORY_ACTIONS = frozenset(
    {
        ResponseAction.LOG_ONLY,
        ResponseAction.INVESTIGATE_PROCESS,
        ResponseAction.REVIEW_FILE_ACTIVITY,
        ResponseAction.COLLECT_ADDITIONAL_EVIDENCE,
    }
)

AUTHORIZATION_ACTIONS = frozenset(
    {
        ResponseAction.ISOLATE_HOST,
        ResponseAction.TERMINATE_PROCESS,
        ResponseAction.QUARANTINE_FILE,
    }
)

UNAVAILABLE_BY_DEFAULT = frozenset({ResponseAction.ISOLATE_HOST})


def action_class_for(action: ResponseAction) -> ActionClass:
    if action in UNAVAILABLE_BY_DEFAULT:
        return ActionClass.UNAVAILABLE
    if action in AUTHORIZATION_ACTIONS:
        return ActionClass.REQUIRES_AUTHORIZATION
    return ActionClass.ADVISORY
