"""Liveness payload for the API process. No detection results are emitted."""

from __future__ import annotations

from rdp_common.enums import SCHEMA_VERSION
from rdp_common.settings import AppConfig


def build_health(config: AppConfig) -> dict[str, object]:
    """Report that the API loaded configuration. Does not query detectors."""

    status = "ok" if config.loaded_files else "error"
    return {
        "status": status,
        "service": "api",
        "app_name": config.app_name,
        "schema_version": config.schema_version,
        "expected_schema_version": SCHEMA_VERSION,
        "prevention_dry_run": config.prevention_dry_run,
        "config_dir": config.config_dir,
        "config_files_loaded": list(config.loaded_files),
    }
