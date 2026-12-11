"""XGBoost trainer. Fails clearly if the dependency is missing; no silent fallback."""

from __future__ import annotations

from sklearn.pipeline import Pipeline

from engine.ml.exceptions import XGBoostUnavailableError
from engine.ml.train.preprocess import FeatureFrameAdapter
from rdp_common.settings import XGBoostTrainConfig


def _import_xgb_classifier():
    try:
        from xgboost import XGBClassifier
    except ImportError as exc:  # pragma: no cover - exercised when the extra is absent
        raise XGBoostUnavailableError(
            "XGBoost is not installed. Install project dependencies with "
            '`pip install -e ".[dev]"` (includes xgboost). '
            "This pipeline will not silently substitute another algorithm."
        ) from exc
    return XGBClassifier


def build_xgboost_pipeline(
    config: XGBoostTrainConfig,
    *,
    random_state: int,
    scale_pos_weight: float | None = None,
) -> Pipeline:
    xgb_classifier = _import_xgb_classifier()
    params = {
        "n_estimators": config.n_estimators,
        "max_depth": config.max_depth,
        "learning_rate": config.learning_rate,
        "subsample": config.subsample,
        "colsample_bytree": config.colsample_bytree,
        "random_state": random_state,
        "n_jobs": 1,
        "objective": "binary:logistic",
        "eval_metric": "logloss",
        "tree_method": "hist",
    }
    if scale_pos_weight is not None:
        params["scale_pos_weight"] = scale_pos_weight
    classifier = xgb_classifier(**params)
    return Pipeline(
        steps=[
            ("features", FeatureFrameAdapter()),
            ("classifier", classifier),
        ]
    )
