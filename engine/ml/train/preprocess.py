"""Deterministic feature-frame adapter used by training and future inference."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin

from engine.ml.schema import FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION, LABEL_COLUMN


class FeatureFrameAdapter(BaseEstimator, TransformerMixin):
    """Select and order FeatureVector-derived columns. Does not impute or invent values."""

    def __init__(self, columns: Sequence[str] | None = None) -> None:
        self.columns = tuple(columns) if columns is not None else FEATURE_COLUMNS
        self.feature_schema_version = FEATURE_SCHEMA_VERSION

    def fit(self, X: pd.DataFrame | np.ndarray, y: Sequence[int] | None = None) -> FeatureFrameAdapter:
        if y is not None and LABEL_COLUMN in getattr(X, "columns", []):
            raise ValueError("Target leakage: cannot fit preprocessor on a frame that includes 'label'.")
        self.n_features_in_ = len(self.columns)
        self.feature_names_in_ = np.array(self.columns, dtype=object)
        return self

    def transform(self, X: pd.DataFrame | np.ndarray) -> np.ndarray:
        if isinstance(X, pd.DataFrame):
            if LABEL_COLUMN in X.columns:
                raise ValueError("Target leakage: transform received the 'label' column.")
            missing = [column for column in self.columns if column not in X.columns]
            if missing:
                raise ValueError(f"Feature frame missing columns: {missing}")
            ordered = X.loc[:, list(self.columns)]
            return ordered.to_numpy(dtype=np.float64, copy=True)
        array = np.asarray(X, dtype=np.float64)
        if array.ndim != 2 or array.shape[1] != len(self.columns):
            raise ValueError(
                f"Expected array with {len(self.columns)} columns in schema order; got shape {array.shape}"
            )
        return array

    def get_feature_names_out(self, input_features: Sequence[str] | None = None) -> np.ndarray:
        return np.array(self.columns, dtype=object)
