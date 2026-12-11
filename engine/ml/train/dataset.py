"""Load and validate an explicitly supplied labeled table.

This loader never reads Redis, never labels live telemetry, and never
synthesizes ransomware rows.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd

from engine.ml.exceptions import DatasetValidationError, LabeledDatasetRequired
from engine.ml.schema import (
    ALLOWED_LABELS,
    FEATURE_COLUMNS,
    FEATURE_SCHEMA_VERSION,
    IDENTITY_BLOCKLIST,
    LABEL_COLUMN,
    METADATA_COLUMNS,
)
from rdp_common.settings import MlTrainingConfig


@dataclass(frozen=True)
class LabeledDataset:
    frame: pd.DataFrame
    feature_columns: tuple[str, ...]
    label_column: str
    dataset_id: str
    checksum_sha256: str
    n_rows: int
    origin: str
    is_test_fixture: bool
    feature_schema_version: str = FEATURE_SCHEMA_VERSION


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_labeled_csv(
    path: Path | str,
    *,
    dataset_id: str,
    config: MlTrainingConfig,
    origin: str | None = None,
) -> LabeledDataset:
    dataset_path = Path(path)
    if not dataset_path.is_file():
        raise LabeledDatasetRequired(
            f"Labeled dataset not found: {dataset_path}. "
            "Offline training requires an explicit labeled table. "
            "This pipeline does not auto-label telemetry, infer ransomware from entropy, "
            "or synthesize malicious samples."
        )

    try:
        raw = pd.read_csv(dataset_path)
    except Exception as exc:  # noqa: BLE001 - surface parse failures as validation
        raise DatasetValidationError(f"Could not parse labeled CSV {dataset_path}: {exc}") from exc

    if raw.empty:
        raise DatasetValidationError("Labeled dataset is empty.")

    missing = [column for column in FEATURE_COLUMNS if column not in raw.columns]
    if LABEL_COLUMN not in raw.columns:
        missing.append(LABEL_COLUMN)
    if missing:
        raise DatasetValidationError(
            "Labeled dataset is missing required columns: "
            + ", ".join(missing)
            + ". Labels must be supplied by the caller; they are not inferred."
        )

    leakage = [column for column in raw.columns if column in IDENTITY_BLOCKLIST and column != LABEL_COLUMN]
    feature_names = set(FEATURE_COLUMNS)
    if LABEL_COLUMN in feature_names:
        leakage.append(LABEL_COLUMN)
    extra_blocked = [column for column in raw.columns if column in feature_names and column == LABEL_COLUMN]
    if leakage or extra_blocked:
        raise DatasetValidationError(
            "Refusing to train: identifier or target columns would leak into features: "
            + ", ".join(sorted(set(leakage + extra_blocked)))
        )

    ordered = raw.loc[:, list(FEATURE_COLUMNS)].copy()
    malformed_rows: list[int] = []
    for column in FEATURE_COLUMNS:
        coerced = pd.to_numeric(ordered[column], errors="coerce")
        original = ordered[column]
        invalid = original.notna() & original.astype(str).str.strip().ne("") & coerced.isna() & original.map(
            lambda value: not isinstance(value, (int, float))
        )
        # Values that were non-numeric strings become NaN; treat truly unparsable non-empty as malformed.
        unparsable = original.notna() & ~original.astype(str).str.strip().isin(("", "nan", "None", "NaN")) & coerced.isna()
        if bool(unparsable.any()):
            malformed_rows.extend(int(i) for i in ordered.index[unparsable])
        ordered[column] = coerced
    if malformed_rows:
        raise DatasetValidationError(
            f"Malformed non-numeric feature values in rows: {sorted(set(malformed_rows))[:20]}"
        )

    labels = pd.to_numeric(raw[LABEL_COLUMN], errors="coerce")
    if labels.isna().any():
        raise DatasetValidationError("Target column 'label' contains non-numeric or empty values.")
    labels = labels.astype(int)
    illegal = sorted(set(labels.unique()) - ALLOWED_LABELS)
    if illegal:
        raise DatasetValidationError(
            f"Target column 'label' has unsupported values {illegal}. "
            "Allowed labels are 0 and 1, supplied by the dataset owner. "
            "This is not an automatic ransomware verdict."
        )

    if len(ordered) < config.min_rows:
        raise DatasetValidationError(
            f"Dataset has {len(ordered)} rows; at least {config.min_rows} labeled rows are required."
        )

    origin_value = origin
    if origin_value is None and "dataset_origin" in raw.columns:
        origin_value = str(raw["dataset_origin"].iloc[0])
    origin_value = origin_value or "unspecified"
    is_test_fixture = origin_value == "test_fixture" or "TEST_FIXTURE" in dataset_path.name.upper()

    frame = ordered
    frame[LABEL_COLUMN] = labels.to_numpy()
    unused = [column for column in raw.columns if column not in FEATURE_COLUMNS and column not in METADATA_COLUMNS and column != LABEL_COLUMN]
    del unused  # extra columns are ignored, not used as features

    return LabeledDataset(
        frame=frame.reset_index(drop=True),
        feature_columns=FEATURE_COLUMNS,
        label_column=LABEL_COLUMN,
        dataset_id=dataset_id,
        checksum_sha256=_sha256_file(dataset_path),
        n_rows=len(frame),
        origin=origin_value,
        is_test_fixture=is_test_fixture,
    )


def split_xy(dataset: LabeledDataset) -> tuple[pd.DataFrame, pd.Series]:
    features = dataset.frame.loc[:, list(dataset.feature_columns)]
    labels = dataset.frame[dataset.label_column]
    if dataset.label_column in features.columns:
        raise DatasetValidationError("Target leakage: label column is present in the feature matrix.")
    return features, labels
