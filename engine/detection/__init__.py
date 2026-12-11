"""Slice 7 detection: rules, correlation, and advisory risk scoring.

This package never suspends processes, changes firewalls, or quarantines files.
Recommended actions are strings only.
"""

from engine.detection.pipeline import evaluate_feature_vector
from engine.detection.types import MlEvidence, RuleResult

__all__ = ["MlEvidence", "RuleResult", "evaluate_feature_vector"]
