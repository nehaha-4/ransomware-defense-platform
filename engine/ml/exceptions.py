"""Errors for the offline training pipeline."""


class LabeledDatasetRequired(ValueError):
    """Raised when training is attempted without an explicit labeled dataset."""


class DatasetValidationError(ValueError):
    """Raised when a labeled table fails schema, label, or leakage checks."""


class ArtifactExistsError(FileExistsError):
    """Raised when a versioned artifact path already exists."""


class XGBoostUnavailableError(RuntimeError):
    """Raised when XGBoost cannot be imported. No fallback algorithm is used."""


XGBoostUnavailableError = XGBoostUnavailableError


class EmptyEvaluationError(ValueError):
    """Raised when evaluation is requested on an empty label vector."""


EmptyEvaluationError = EmptyEvaluationError
