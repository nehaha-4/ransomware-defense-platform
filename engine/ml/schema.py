"""Training-data contract derived from Slice 4 FeatureVector numeric fields.

This module does not invent extra behavioral features. Nested non-numeric
fields (extension lists, parent/child pairs, status/protocol histograms) are
omitted because they are not tabular scalars. Callers must supply labels;
telemetry is never auto-labeled.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, get_args, get_origin

from pydantic import BaseModel
from pydantic.fields import FieldInfo

from engine.features.assembler import FileWindowFeatures, FeatureVector, HostWindowFeatures, NetworkWindowFeatures

FEATURE_SCHEMA_VERSION = "fv1"
LABEL_COLUMN = "label"
ALLOWED_LABELS = frozenset({0, 1})
ALLOWED_LABELS = ALLOWED_LABELS
METADATA_COLUMNS = frozenset({"dataset_origin", "row_id", "fixture_note"})
METADATA_COLUMNS = METADATA_COLUMNS
IDENTITY_BLOCKLIST = frozenset(
    {
        "host_id",
        "process_guid",
        "pid",
        "grouping_strategy",
        "window_name",
        "window_start",
        "window_end",
        "window_mode",
        "source_event_ids",
        LABEL_COLUMN,
        "ransomware",
        "malicious",
        "risk",
        "score",
    }
)
IDENTITY_BLOCKLIST = IDENTITY_BLOCKLIST


def _is_scalar_numeric(annotation: Any) -> bool:
    origin = get_origin(annotation)
    if origin in (dict, list, tuple):
        return False
    args = [a for a in get_args(annotation) if a is not type(None)]
    candidates = args or [annotation]
    return all(candidate in (int, float) for candidate in candidates)


def _numeric_field_names(model: type[BaseModel], prefix: str) -> tuple[str, ...]:
    names: list[str] = []
    field: FieldInfo
    for name, field in model.model_fields.items():
        if _is_scalar_numeric(field.annotation):
            names.append(f"{prefix}{name}")
    return tuple(names)


FILE_FEATURE_COLUMNS = _numeric_field_names(FileWindowFeatures, "file_")
HOST_FEATURE_COLUMNS = _numeric_field_names(HostWindowFeatures, "host_")
NETWORK_FEATURE_COLUMNS = _numeric_field_names(NetworkWindowFeatures, "network_")
FEATURE_COLUMNS: tuple[str, ...] = FILE_FEATURE_COLUMNS + HOST_FEATURE_COLUMNS + NETWORK_FEATURE_COLUMNS


def flatten_feature_vector(vector: FeatureVector) -> dict[str, float | None]:
    """Map a FeatureVector onto the frozen training column order."""

    row: dict[str, float | None] = {}
    for prefix, payload in (
        ("file_", vector.file),
        ("host_", vector.host),
        ("network_", vector.network),
    ):
        dumped = payload.model_dump()
        for key, value in dumped.items():
            column = f"{prefix}{key}"
            if column in FEATURE_COLUMNS:
                row[column] = None if value is None else float(value)
    return {column: row.get(column) for column in FEATURE_COLUMNS}


def ordered_feature_row(values: Mapping[str, Any]) -> dict[str, float | None]:
    """Reindex a mapping onto FEATURE_COLUMNS. Unknown keys are ignored."""

    row: dict[str, float | None] = {}
    for column in FEATURE_COLUMNS:
        if column not in values or values[column] is None or values[column] == "":
            row[column] = None
            continue
        row[column] = float(values[column])
    return row
