"""CLI: evaluate a RiskScore fixture. Defaults to dry-run. No daemon."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from engine.response.pipeline import evaluate_response
from engine.response.types import ResponseAction
from rdp_common.schemas.risk import RiskScore
from rdp_common.settings import load_config


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate response policy for one RiskScore JSON file. "
            "Defaults to dry-run. Does not start a background responder."
        )
    )
    parser.add_argument("--risk-score", required=True, help="Path to RiskScore JSON (test fixture or explicit dump).")
    parser.add_argument("--dry-run", action="store_true", default=True, help="Force dry-run (default).")
    parser.add_argument("--execute", action="store_true", default=False, help="Request live execution (still needs auth).")
    parser.add_argument("--authorize", action="store_true", default=False, help="Explicit authorization flag.")
    parser.add_argument("--action", default=None, help="Optional single ResponseAction value.")
    parser.add_argument("--target", default=None, help="Optional PID or file path.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    score = RiskScore.model_validate_json(Path(args.risk_score).read_text(encoding="utf-8"))
    action = ResponseAction(args.action) if args.action else None
    dry_run = True if not args.execute else False
    decisions = evaluate_response(
        score,
        action=action,
        target=args.target,
        authorized=args.authorize,
        execute=args.execute,
        dry_run=dry_run,
        config=load_config(),
    )
    payload = [item.model_dump(mode="json") for item in decisions]
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
