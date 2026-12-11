"""CLI: score an explicit FeatureVector JSON fixture. Does not consume live Redis."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from engine.detection.pipeline import evaluate_feature_vector
from engine.detection.types import MlEvidence
from engine.features.assembler import FeatureVector
from rdp_common.settings import load_config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate detection rules and risk scoring for one FeatureVector JSON file. "
            "Does not read live telemetry or execute prevention."
        )
    )
    parser.add_argument("--features", required=True, help="Path to FeatureVector JSON (test fixture or explicit dump).")
    parser.add_argument("--ml-json", default=None, help="Optional MlEvidence JSON with p_rf/p_xgb.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    path = Path(args.features)
    vector = FeatureVector.model_validate_json(path.read_text(encoding="utf-8"))
    ml = None
    if args.ml_json:
        ml = MlEvidence.model_validate_json(Path(args.ml_json).read_text(encoding="utf-8"))
    score = evaluate_feature_vector(vector, ml=ml, config=load_config())
    print(json.dumps(score.model_dump(mode="json"), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
