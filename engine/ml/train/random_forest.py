"""Random Forest trainer. Offline only; does not claim ransomware detection by itself."""

from __future__ import annotations

from sklearn.ensemble import RandomForestClassifier
from sklearn.pipeline import Pipeline

from engine.ml.train.preprocess import FeatureFrameAdapter
from rdp_common.settings import RandomForestTrainConfig


def build_random_forest_pipeline(
    config: RandomForestTrainConfig,
    *,
    random_state: int,
) -> Pipeline:
    classifier = RandomForestClassifier(
        n_estimators=config.n_estimators,
        max_depth=config.max_depth,
        min_samples_leaf=config.min_samples_leaf,
        class_weight=config.class_weight,
        random_state=random_state,
        n_jobs=1,
    )
    return Pipeline(
        steps=[
            ("features", FeatureFrameAdapter()),
            ("classifier", classifier),
        ]
    )
