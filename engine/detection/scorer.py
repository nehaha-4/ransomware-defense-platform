"""Uncalibrated risk index and separate confidence.

Scoring model (risk-v1)
-----------------------
risk is an integer evidence index in [min_risk, max_risk], not P(ransomware)
and not equal to confidence.

    rule_points = sum(points of triggered rules)
    ml_points   = rf_weight * p_rf + xgb_weight * p_xgb
                  (omitted terms if that score is missing; missing is not zero)
    correlation_bonus = configured bonus for N distinct active planes
        planes = {filesystem, host, network, ml}
        filesystem/host/network activate when any rule on that plane triggers
        ml activates when max(available p_rf, p_xgb) >= plane_threshold
    raw = rule_points + ml_points + correlation_bonus
    risk = clip(round(raw), min_risk, max_risk)

The correlation bonus is justified as extra weight for independent agreement,
not a second copy of the same sensor. One plane never receives that bonus
(default bonus for 1 plane is 0).

confidence is observability + agreement, not risk intensity:

    if the window has zero events and no ML evidence:
        confidence = empty_window (default 0)
    else:
        confidence = clip(
            n_triggered_rules * per_triggered_rule
            + n_active_planes * per_active_plane
            + (ml_present_bonus if any model score is present else 0)
            - n_missing_key_features * missing_feature_penalty,
            min_value, max_value
        )

Key features counted as missing only when the value is None (0 is observed).
"""

from __future__ import annotations

from engine.detection.types import CorrelationResult, MlEvidence, RuleResult
from engine.features.assembler import FeatureVector
from rdp_common.settings import DetectionConfig

KEY_FEATURES = (
    "file.entropy_mean",
    "file.entropy_max",
    "file.write_bytes_per_sec",
    "host.cpu_max",
    "host.file_handles_max",
    "network.bytes_sent_total",
    "network.bytes_recv_total",
)


def missing_key_feature_count(vector: FeatureVector) -> int:
    values = {
        "file.entropy_mean": vector.file.entropy_mean,
        "file.entropy_max": vector.file.entropy_max,
        "file.write_bytes_per_sec": vector.file.write_bytes_per_sec,
        "host.cpu_max": vector.host.cpu_max,
        "host.file_handles_max": vector.host.file_handles_max,
        "network.bytes_sent_total": vector.network.bytes_sent_total,
        "network.bytes_recv_total": vector.network.bytes_recv_total,
    }
    return sum(1 for name in KEY_FEATURES if values[name] is None)


def ml_points(ml: MlEvidence | None, config: DetectionConfig) -> float:
    if ml is None:
        return 0.0
    total = 0.0
    if ml.p_rf is not None:
        total += config.ml_plane.rf_weight * ml.p_rf
    if ml.p_xgb is not None:
        total += config.ml_plane.xgb_weight * ml.p_xgb
    return total


def compute_risk(
    results: tuple[RuleResult, ...],
    correlation: CorrelationResult,
    ml: MlEvidence | None,
    config: DetectionConfig,
) -> int:
    raw = sum(item.points for item in results) + correlation.bonus + ml_points(ml, config)
    rounded = int(round(raw))
    return max(config.scoring.min_risk, min(config.scoring.max_risk, rounded))


def compute_confidence(
    vector: FeatureVector,
    results: tuple[RuleResult, ...],
    correlation: CorrelationResult,
    ml: MlEvidence | None,
    config: DetectionConfig,
) -> float:
    cfg = config.confidence
    ml_present = ml is not None and (ml.p_rf is not None or ml.p_xgb is not None)
    if vector.event_count == 0 and not ml_present:
        return max(cfg.min_value, min(cfg.max_value, cfg.empty_window))
    triggered = sum(1 for item in results if item.triggered)
    missing = missing_key_feature_count(vector)
    raw = (
        triggered * cfg.per_triggered_rule
        + correlation.plane_count * cfg.per_active_plane
        + (cfg.ml_present_bonus if ml_present else 0.0)
        - missing * cfg.missing_feature_penalty
    )
    return max(cfg.min_value, min(cfg.max_value, raw))
