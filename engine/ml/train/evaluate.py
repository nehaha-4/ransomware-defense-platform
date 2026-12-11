"""Typed evaluation for binary classifiers. Undefined metrics stay unset."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np
from pydantic import BaseModel, ConfigDict, Field
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)

from engine.ml.exceptions import EmptyEvaluationError


class EvaluationResult(BaseModel):
    """Hold-out metrics. Fixture datasets must not be reported as live detections."""

    model_config = ConfigDict(frozen=True)

    algorithm: str
    n_samples: int
    n_positive: int
    n_negative: int
    accuracy: float | None = None
    precision: float | None = None
    recall: float | None = None
    f1: float | None = None
    roc_auc: float | None = None
    confusion_matrix: tuple[tuple[int, ...], ...] | None = None
    undefined_metrics: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()
    feature_schema_version: str
    dataset_id: str
    is_test_fixture: bool = False


def _as_int_array(values: Sequence[int] | np.ndarray) -> np.ndarray:
    return np.asarray(values, dtype=int).reshape(-1)


def evaluate_binary_classifier(
    y_true: Sequence[int] | np.ndarray,
    y_pred: Sequence[int] | np.ndarray,
    *,
    algorithm: str,
    feature_schema_version: str,
    dataset_id: str,
    is_test_fixture: bool,
    y_score: Sequence[float] | np.ndarray | None = None,
) -> EvaluationResult:
    truth = _as_int_array(y_true)
    predicted = _as_int_array(y_pred)
    if truth.size == 0:
        raise EmptyEvaluationError("Evaluation set is empty; metrics are not defined.")
    if truth.shape != predicted.shape:
        raise ValueError("y_true and y_pred must have the same length.")

    n_positive = int((truth == 1).sum())
    n_negative = int((truth == 0).sum())
    undefined: list[str] = []
    notes: list[str] = []

    accuracy = float(accuracy_score(truth, predicted))
    precision = float(precision_score(truth, predicted, zero_division=0))
    recall = float(recall_score(truth, predicted, zero_division=0))
    f1 = float(f1_score(truth, predicted, zero_division=0))
    matrix = confusion_matrix(truth, predicted, labels=[0, 1])
    packed = tuple(tuple(int(v) for v in row) for row in matrix)

    roc_auc: float | None = None
    unique = np.unique(truth)
    if unique.size < 2:
        undefined.append("roc_auc")
        notes.append("roc_auc is undefined because the evaluation labels contain a single class.")
    elif y_score is None:
        undefined.append("roc_auc")
        notes.append("roc_auc is undefined because class scores were not provided.")
    else:
        scores = np.asarray(y_score, dtype=float).reshape(-1)
        if scores.shape != truth.shape:
            raise ValueError("y_score must have the same length as y_true.")
        roc_auc = float(roc_auc_score(truth, scores))

    if is_test_fixture:
        notes.append("Metrics were computed on a TEST FIXTURE dataset, not live ransomware telemetry.")

    return EvaluationResult(
        algorithm=algorithm,
        n_samples=int(truth.size),
        n_positive=n_positive,
        n_negative=n_negative,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        f1=f1,
        roc_auc=roc_auc,
        confusion_matrix=packed,
        undefined_metrics=tuple(undefined),
        notes=tuple(notes),
        feature_schema_version=feature_schema_version,
        dataset_id=dataset_id,
        is_test_fixture=is_test_fixture,
    )
