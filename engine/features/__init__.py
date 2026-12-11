"""Slice 4: time windows and descriptive feature assembly. No ML or scoring."""

from engine.features.assembler import (
    EntityKey,
    FeatureVector,
    FileWindowFeatures,
    HostWindowFeatures,
    NetworkWindowFeatures,
    assemble_all_architecture_windows,
    assemble_empty,
    assemble_for_window,
    assemble_window,
    entity_key_for,
)
from engine.features.store import FeatureStore
from engine.features.windows import (
    ARCHITECTURE_WINDOWS,
    TimeWindow,
    WindowName,
    group_into_tumbling_windows,
    tumbling_window,
)

__all__ = [
    "ARCHITECTURE_WINDOWS",
    "EntityKey",
    "FeatureStore",
    "FeatureVector",
    "FileWindowFeatures",
    "HostWindowFeatures",
    "NetworkWindowFeatures",
    "TimeWindow",
    "WindowName",
    "assemble_all_architecture_windows",
    "assemble_empty",
    "assemble_for_window",
    "assemble_window",
    "entity_key_for",
    "group_into_tumbling_windows",
    "tumbling_window",
]
