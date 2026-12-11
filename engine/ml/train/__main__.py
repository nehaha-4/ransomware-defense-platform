"""CLI: python -m engine.ml.train --dataset PATH --dataset-id ID

Requires an explicit labeled CSV. Does not train from Redis or Postgres.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from engine.ml.exceptions import DatasetValidationError, LabeledDatasetRequired, XGBoostUnavailableError
from engine.ml.train.pipeline import run_offline_training
from rdp_common.settings import load_config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Offline training for Random Forest and XGBoost. "
            "A labeled dataset must be supplied; live telemetry is not used."
        )
    )
    parser.add_argument(
        "--dataset",
        required=True,
        help="Path to a labeled CSV with FeatureVector columns plus a 'label' column (0/1).",
    )
    parser.add_argument(
        "--dataset-id",
        required=True,
        help="Caller-supplied dataset identifier recorded in artifact metadata.",
    )
    parser.add_argument(
        "--origin",
        default=None,
        help="Optional dataset origin label, e.g. test_fixture. Never inferred as ransomware.",
    )
    parser.add_argument(
        "--artifact-dir",
        default=None,
        help="Directory for versioned joblib artifacts (defaults to config ml.training.artifact_dir).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        config = load_config()
        result = run_offline_training(
            args.dataset,
            dataset_id=args.dataset_id,
            config=config,
            artifact_dir=args.artifact_dir,
            origin=args.origin,
        )
    except (LabeledDatasetRequired, DatasetValidationError, XGBoostUnavailableError, FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    payload = {
        "dataset_id": result.dataset_id,
        "is_test_fixture": result.is_test_fixture,
        "feature_schema_version": result.feature_schema_version,
        "n_train": result.n_train,
        "n_eval": result.n_eval,
        "random_forest_artifact": result.random_forest.metadata.artifact_path,
        "xgboost_artifact": result.xgboost.metadata.artifact_path,
        "note": "Training used only the supplied labeled file. Metrics are not live detections.",
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
