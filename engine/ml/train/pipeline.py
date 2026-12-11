"""Offline training orchestration. Never reads Redis or live event streams."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.model_selection import train_test_split
from sqlalchemy.orm import Session

from engine.ml.artifacts import ArtifactMetadata, save_sklearn_artifact
from engine.ml.schema import FEATURE_SCHEMA_VERSION
from engine.ml.train.dataset import LabeledDataset, load_labeled_csv, split_xy
from engine.ml.train.evaluate import EvaluationResult, evaluate_binary_classifier
from engine.ml.train.persist import record_training_artifact
from engine.ml.train.random_forest import build_random_forest_pipeline
from engine.ml.train.xgboost import build_xgboost_pipeline
from rdp_common.settings import AppConfig, MlTrainingConfig, load_config
from rdp_common.time import utcnow


@dataclass(frozen=True)
class FittedModel:
    algorithm: str
    metadata: ArtifactMetadata
    evaluation: EvaluationResult


@dataclass(frozen=True)
class TrainingRunResult:
    dataset_id: str
    dataset_checksum_sha256: str
    is_test_fixture: bool
    feature_schema_version: str
    n_train: int
    n_eval: int
    random_forest: FittedModel
    xgboost: FittedModel


def _scale_pos_weight(y: np.ndarray) -> float | None:
    n_pos = int((y == 1).sum())
    n_neg = int((y == 0).sum())
    if n_pos == 0 or n_neg == 0:
        return None
    return n_neg / n_pos


def _scores_and_labels(pipeline, features) -> tuple[np.ndarray, np.ndarray]:
    predicted = pipeline.predict(features)
    if hasattr(pipeline, "predict_proba"):
        scores = pipeline.predict_proba(features)[:, 1]
    else:
        scores = None
    return predicted, scores


def run_offline_training(
    dataset_path: Path | str,
    *,
    dataset_id: str,
    config: AppConfig | None = None,
    artifact_dir: Path | str | None = None,
    origin: str | None = None,
    session: Session | None = None,
) -> TrainingRunResult:
    """Train RF and XGBoost from an explicit labeled CSV. Does not touch live telemetry."""

    app_config = config or load_config()
    train_cfg: MlTrainingConfig = app_config.ml.training
    labeled = load_labeled_csv(
        dataset_path,
        dataset_id=dataset_id,
        config=train_cfg,
        origin=origin,
    )
    features, labels = split_xy(labeled)
    stratify = labels if set(labels.unique()) == {0, 1} and labels.value_counts().min() >= 2 else None
    x_train, x_eval, y_train, y_eval = train_test_split(
        features,
        labels,
        test_size=train_cfg.test_size,
        random_state=train_cfg.random_seed,
        stratify=stratify,
    )

    output_dir = Path(artifact_dir) if artifact_dir is not None else Path(train_cfg.artifact_dir)
    trained_at = utcnow()

    rf = build_random_forest_pipeline(train_cfg.random_forest, random_state=train_cfg.random_seed)
    rf.fit(x_train, y_train)
    rf_pred, rf_scores = _scores_and_labels(rf, x_eval)
    rf_eval = evaluate_binary_classifier(
        y_eval.to_numpy(),
        rf_pred,
        y_score=rf_scores,
        algorithm="random_forest",
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        dataset_id=labeled.dataset_id,
        is_test_fixture=labeled.is_test_fixture,
    )
    rf_meta = save_sklearn_artifact(
        rf,
        directory=output_dir,
        algorithm="random_forest",
        dataset_id=labeled.dataset_id,
        dataset_checksum_sha256=labeled.checksum_sha256,
        dataset_origin=labeled.origin,
        is_test_fixture=labeled.is_test_fixture,
        evaluation=rf_eval,
        random_seed=train_cfg.random_seed,
        trained_at=trained_at,
    )

    xgb = build_xgboost_pipeline(
        train_cfg.xgboost,
        random_state=train_cfg.random_seed,
        scale_pos_weight=_scale_pos_weight(y_train.to_numpy()),
    )
    xgb.fit(x_train, y_train)
    xgb_pred, xgb_scores = _scores_and_labels(xgb, x_eval)
    xgb_eval = evaluate_binary_classifier(
        y_eval.to_numpy(),
        xgb_pred,
        y_score=xgb_scores,
        algorithm="xgboost",
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        dataset_id=labeled.dataset_id,
        is_test_fixture=labeled.is_test_fixture,
    )
    xgb_meta = save_sklearn_artifact(
        xgb,
        directory=output_dir,
        algorithm="xgboost",
        dataset_id=labeled.dataset_id,
        dataset_checksum_sha256=labeled.checksum_sha256,
        dataset_origin=labeled.origin,
        is_test_fixture=labeled.is_test_fixture,
        evaluation=xgb_eval,
        random_seed=train_cfg.random_seed,
        trained_at=trained_at,
    )

    if session is not None:
        record_training_artifact(session, rf_meta)
        record_training_artifact(session, xgb_meta)

    return TrainingRunResult(
        dataset_id=labeled.dataset_id,
        dataset_checksum_sha256=labeled.checksum_sha256,
        is_test_fixture=labeled.is_test_fixture,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        n_train=len(x_train),
        n_eval=len(x_eval),
        random_forest=FittedModel(algorithm="random_forest", metadata=rf_meta, evaluation=rf_eval),
        xgboost=FittedModel(algorithm="xgboost", metadata=xgb_meta, evaluation=xgb_eval),
    )
