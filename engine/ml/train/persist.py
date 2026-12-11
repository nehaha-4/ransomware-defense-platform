"""Persist training metadata onto the existing ml_models table. Does not create a new database."""

from __future__ import annotations

from sqlalchemy.orm import Session

from engine.ml.artifacts import ArtifactMetadata
from services.api.app.db.models import MlModel


def record_training_artifact(session: Session, metadata: ArtifactMetadata) -> MlModel:
    """Insert a registry row. Newly trained models stay inactive."""

    row = MlModel(
        name=metadata.algorithm,
        version=metadata.version,
        artifact_path=metadata.artifact_path,
        checksum_sha256=metadata.checksum_sha256,
        metrics={
            "evaluation": metadata.evaluation,
            "algorithm": metadata.algorithm,
            "feature_schema_version": metadata.feature_schema_version,
            "dataset_id": metadata.dataset_id,
            "dataset_checksum_sha256": metadata.dataset_checksum_sha256,
            "dataset_origin": metadata.dataset_origin,
            "is_test_fixture": metadata.is_test_fixture,
            "status": metadata.status,
            "library_versions": metadata.library_versions,
            "random_seed": metadata.random_seed,
            "trained_at": metadata.trained_at.isoformat(),
        },
        is_active=False,
    )
    session.add(row)
    session.commit()
    session.refresh(row)
    return row
