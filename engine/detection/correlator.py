"""Correlate independent telemetry planes inside a single feature window.

Correlation never merges unrelated FeatureVector windows. Canary files are
not in the current schema, so this module does not invent a canary plane.
"""

from __future__ import annotations

from engine.detection.types import CorrelationResult, MlEvidence, PlaneName, RuleResult
from rdp_common.settings import DetectionConfig


def _ml_plane_strength(ml: MlEvidence | None, config: DetectionConfig) -> float:
    if ml is None:
        return 0.0
    scores = [value for value in (ml.p_rf, ml.p_xgb) if value is not None]
    if not scores:
        return 0.0
    peak = max(scores)
    if peak < config.ml_plane.plane_threshold:
        return 0.0
    weighted = 0.0
    if ml.p_rf is not None:
        weighted += config.ml_plane.rf_weight * ml.p_rf
    if ml.p_xgb is not None:
        weighted += config.ml_plane.xgb_weight * ml.p_xgb
    return min(1.0, weighted / 100.0)


def correlate(
    results: tuple[RuleResult, ...],
    *,
    ml: MlEvidence | None,
    config: DetectionConfig,
) -> CorrelationResult:
    """Count distinct active planes for one window. Independent agreement adds a bonus."""

    active: list[PlaneName] = []
    for plane in ("filesystem", "host", "network"):
        if any(item.triggered and item.plane == plane for item in results):
            active.append(plane)  # type: ignore[arg-type]
    if _ml_plane_strength(ml, config) >= config.correlation.plane_active_min:
        active.append("ml")
    count = len(active)
    bonus = int(config.correlation.plane_bonuses.get(count, config.correlation.plane_bonuses.get(4, 30) if count >= 4 else 0))
    explanation = (
        f"active_planes={list(active)} count={count} bonus={bonus}. "
        "Bonus applies only when independent planes in the same window agree."
    )
    return CorrelationResult(active_planes=tuple(active), plane_count=count, bonus=bonus, explanation=explanation)
