"""Evaluate one FeatureVector into a RiskScore. Offline and explicit.

Does not read Redis telemetry, train models, or execute prevention.
"""

from __future__ import annotations

import json
from uuid import uuid5, UUID, NAMESPACE_URL

from sqlalchemy.orm import Session

from engine.bus import RedisStreamBus
from engine.detection.actions import recommended_actions
from engine.detection.correlator import correlate
from engine.detection.rules import evaluate_rules
from engine.detection.scorer import compute_confidence, compute_risk
from engine.detection.types import MlEvidence
from engine.features.assembler import FeatureVector
from rdp_common.schemas.risk import ContributingSignal, RiskScore
from rdp_common.settings import AppConfig, DetectionConfig, load_config
from engine.detection.persist import persist_risk_score


def _stable_event_id(vector: FeatureVector, risk: int, confidence: float, signals: list[str]) -> UUID:
    payload = {
        "host_id": vector.host_id,
        "process_guid": vector.process_guid,
        "window_name": str(vector.window_name),
        "window_start": vector.window_start.isoformat(),
        "window_end": vector.window_end.isoformat(),
        "risk": risk,
        "confidence": round(confidence, 6),
        "signals": signals,
    }
    if vector.process_guid is None and vector.pid is not None:
        payload["pid"] = vector.pid
    return uuid5(NAMESPACE_URL, json.dumps(payload, sort_keys=True, separators=(",", ":")))


def evaluate_feature_vector(
    vector: FeatureVector,
    *,
    ml: MlEvidence | None = None,
    config: AppConfig | DetectionConfig | None = None,
    bus: RedisStreamBus | None = None,
    session: Session | None = None,
    publish: bool = False,
    persist: bool = False,
) -> RiskScore:
    """Score one window. publish/persist default off so live streams are not consumed."""

    if isinstance(config, DetectionConfig):
        detection = config
    else:
        app = config or load_config()
        detection = app.detection

    results = evaluate_rules(vector, detection)
    correlation = correlate(results, ml=ml, config=detection)
    risk = compute_risk(results, correlation, ml, detection)
    confidence = compute_confidence(vector, results, correlation, ml, detection)
    triggered = [item for item in results if item.triggered]
    signal_ids = [item.rule_id for item in triggered]
    if "ml" in correlation.active_planes:
        signal_ids.append("ml_inference_evidence")
    details = [
        ContributingSignal(
            signal=item.rule_id,
            source=item.plane,
            evidence=item.evidence,
            weight=float(item.points),
            triggered=item.triggered,
            details=item.details,
        )
        for item in results
        if item.triggered
    ]
    if ml is not None and (ml.p_rf is not None or ml.p_xgb is not None):
        details.append(
            ContributingSignal(
                signal="ml_inference_evidence",
                source="ml",
                evidence=(
                    f"p_rf={ml.p_rf} p_xgb={ml.p_xgb} origin={ml.origin} "
                    "(uncalibrated model scores, not a verdict)"
                ),
                weight=float((ml.p_rf or 0.0) + (ml.p_xgb or 0.0)),
                triggered="ml" in correlation.active_planes,
                details={"p_rf": ml.p_rf, "p_xgb": ml.p_xgb, "origin": ml.origin},
            )
        )
        if "ml" in correlation.active_planes and "ml_inference_evidence" not in signal_ids:
            signal_ids.append("ml_inference_evidence")
    if correlation.bonus:
        details.append(
            ContributingSignal(
                signal="independent_plane_agreement",
                source="correlation",
                evidence=correlation.explanation,
                weight=float(correlation.bonus),
                triggered=True,
                details={"active_planes": list(correlation.active_planes)},
            )
        )
        signal_ids.append("independent_plane_agreement")

    actions = recommended_actions(results, correlation, detection)
    explanation = (
        f"risk={risk} is an uncalibrated evidence index (not a probability). "
        f"confidence={confidence:.3f} reflects agreement and observability, not risk. "
        f"triggered_rules={ [item.rule_id for item in triggered] }. {correlation.explanation}"
    )
    model_info: dict[str, str] = {}
    if ml is not None:
        if ml.rf_model_id:
            model_info["rf_model_id"] = ml.rf_model_id
        if ml.xgb_model_id:
            model_info["xgb_model_id"] = ml.xgb_model_id
        if ml.feature_schema_version:
            model_info["feature_schema_version"] = ml.feature_schema_version
        model_info["ml_origin"] = ml.origin

    score = RiskScore(
        event_id=_stable_event_id(vector, risk, confidence, signal_ids),
        timestamp=vector.window_end,
        host_id=vector.host_id,
        process_guid=vector.process_guid,
        risk=risk,
        confidence=confidence,
        contributing_signals=signal_ids,
        signal_details=details,
        recommended_actions=actions,
        explanation=explanation,
        p_rf=None if ml is None else ml.p_rf,
        p_xgb=None if ml is None else ml.p_xgb,
        model_info=model_info,
        source_event_ids=list(vector.source_event_ids),
        scoring_version=detection.scoring.scoring_version,
    )
    inserted = True
    if persist:
        if session is None:
            raise ValueError("persist=True requires a SQLAlchemy session")
        _, inserted = persist_risk_score(session, score)
    if publish and inserted:
        if bus is None:
            raise ValueError("publish=True requires a RedisStreamBus")
        bus.publish_risk_score(score)
    return score
