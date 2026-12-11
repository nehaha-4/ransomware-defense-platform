"""Versioned joblib artifacts for offline-trained estimators.

Does not use Redis Streams. Refuses to overwrite an existing artifact path.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import joblib
from pydantic import BaseModel, ConfigDict, Field
from sklearn.pipeline import Pipeline

from engine.ml.exceptions import ArtifactExistsError
from engine.ml.schema import FEATURE_COLUMNS, FEATURE_SCHEMA_VERSION
from engine.ml.train.evaluate import EvaluationResult
from rdp_common.time import utcnow


class ArtifactMetadata(BaseModel):
    model_config = ConfigDict(frozen=True)

    algorithm: str
    version: str
    feature_schema_version: str
    feature_columns: tuple[str, ...]
    dataset_id: str
    dataset_checksum_sha256: str
    dataset_origin: str
    is_test_fixture: bool
    trained_at: datetime
    artifact_path: str
    checksum_sha256: str
    evaluation: dict[str, Any]
    library_versions: dict[str, str]
    random_seed: int
    status: str = "trained_offline"


def _library_versions() -> dict[str, str]:
    import sklearn

    versions = {
        "sklearn": sklearn.__version__,
        "joblib": joblib.__version__,
    }
    try:
        import xgboost

        versions["xgboost"] = xgboost.__version__
    except ImportError:
        versions["xgboost"] = "unavailable"
    return versions


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def artifact_version(algorithm: str, trained_at: datetime) -> str:
    stamp = trained_at.strftime("%Y%m%dT%H%M%SZ")
    return f"{algorithm}-{FEATURE_SCHEMA_VERSION}-{stamp}"


def artifact_paths(directory: Path, version: str) -> tuple[Path, Path]:
    stem = directory / version
    return Path(f"{stem}.joblib"), Path(f"{stem}.meta.json")


def save_sklearn_artifact(
    pipeline: Pipeline,
    *,
    directory: Path | str,
    algorithm: str,
    dataset_id: str,
    dataset_checksum_sha256: str,
    dataset_origin: str,
    is_test_fixture: bool,
    evaluation: EvaluationResult,
    random_seed: int,
    trained_at: datetime | None = None,
) -> ArtifactMetadata:
    output_dir = Path(directory)
    output_dir.mkdir(parents=True, exist_ok=True)
    trained = trained_at or utcnow()
    version = artifact_version(algorithm, trained)
    model_path, meta_path = artifact_paths(output_dir, version)
    if model_path.exists() or meta_path.exists():
        raise ArtifactExistsError(
            f"Refusing to overwrite existing artifact: {model_path} / {meta_path}"
        )

    payload = {
        "pipeline": pipeline,
        "feature_columns": list(FEATURE_COLUMNS),
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "algorithm": algorithm,
    }
    joblib.dump(payload, model_path)
    checksum = sha256_file(model_path)
    metadata = ArtifactMetadata(
        algorithm=algorithm,
        version=version,
        feature_schema_version=FEATURE_SCHEMA_VERSION,
        feature_columns=FEATURE_COLUMNS,
        dataset_id=dataset_id,
        dataset_checksum_sha256=dataset_checksum_sha256,
        dataset_origin=dataset_origin,
        is_test_fixture=is_test_fixture,
        trained_at=trained,
        artifact_path=str(model_path),
        checksum_sha256=checksum,
        evaluation=evaluation.model_dump(mode="json"),
        library_versions=_library_versions(),
        random_seed=random_seed,
        status="trained_offline",
    )
    meta_path.write_text(metadata.model_dump_json(indent=2), encoding="utf-8")
    return metadata


def load_sklearn_artifact(path: Path | str) -> dict[str, Any]:
    loaded = joblib.load(Path(path))
    if not isinstance(loaded, dict) or "pipeline" not in loaded:
        raise ValueError(f"Artifact at {path} is not a recognized training payload.")
    return loaded
