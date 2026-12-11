"""Entropy evidence gate.

High entropy is a filesystem signal. It is never a ransomware verdict by itself.
"""

from __future__ import annotations

from engine.features.assembler import FileWindowFeatures
from rdp_common.settings import DetectionConfig, EntropyDetectionConfig


def entropy_gate_admits(file_features: FileWindowFeatures, config: DetectionConfig) -> tuple[bool, str]:
    """Return whether entropy evidence is admissible for the high-entropy rule."""

    entropy_cfg: EntropyDetectionConfig = config.entropy
    samples = file_features.entropy_sample_count
    peak = file_features.entropy_max
    mean = file_features.entropy_mean
    if samples < entropy_cfg.min_samples:
        return False, f"entropy_sample_count={samples} below min_samples={entropy_cfg.min_samples}"
    if peak is None and mean is None:
        return False, "entropy_max and entropy_mean are unset"
    observed = peak if peak is not None else mean
    if observed is None:
        return False, "no numeric entropy value"
    if observed < entropy_cfg.high_threshold:
        return False, f"entropy {observed:.3f} below high_threshold={entropy_cfg.high_threshold}"
    if entropy_cfg.require_file_activity and file_features.event_count <= 0:
        return False, "entropy without file activity is not admissible"
    return True, f"entropy={observed:.3f} samples={samples} file_events={file_features.event_count}"
