"""Shared fixtures. Tests never need Docker, PostgreSQL, or Redis."""

from __future__ import annotations

import os

import pytest

# The real-time folder watcher is started explicitly by the tests that need it.
os.environ.setdefault("RDP_LIVE_MONITOR", "0")


@pytest.fixture
def offline_api(monkeypatch):
    """An API client whose database and Redis point at closed local ports."""
    monkeypatch.setenv("DATABASE_URL", "postgresql+psycopg://rdp:rdp@127.0.0.1:1/rdp")
    monkeypatch.setenv("REDIS_URL", "redis://127.0.0.1:1/0")
    from fastapi.testclient import TestClient

    from services.api.app.settings import reset_settings_cache
    from services.api.app.main import app

    reset_settings_cache()
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client
    reset_settings_cache()
