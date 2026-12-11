"""Advisory recommended actions. Strings only; nothing is executed."""

from __future__ import annotations

from engine.detection.types import CorrelationResult, RuleResult
from rdp_common.settings import DetectionConfig

# Explicitly not prevention ActionName values.
ADVISORY_ONLY = True


def recommended_actions(
    results: tuple[RuleResult, ...],
    correlation: CorrelationResult,
    config: DetectionConfig,
) -> list[str]:
    actions = config.advisory_actions
    triggered_planes = {item.plane for item in results if item.triggered}
    if correlation.plane_count >= 2:
        chosen = [actions.multi_plane]
        if "filesystem" in triggered_planes:
            chosen.append(actions.filesystem)
        if "host" in triggered_planes:
            chosen.append(actions.host)
        if "network" in triggered_planes:
            chosen.append(actions.network)
        return list(dict.fromkeys(chosen))
    if "filesystem" in triggered_planes:
        return [actions.filesystem]
    if "host" in triggered_planes:
        return [actions.host]
    if "network" in triggered_planes:
        return [actions.network]
    if "ml" in correlation.active_planes:
        return [actions.filesystem]
    return [actions.none]
