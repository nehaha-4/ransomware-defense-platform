"""Short, read-only reachability checks for the API's runtime dependencies.

Each probe has a tight timeout so the dashboard never hangs when PostgreSQL or
Redis is down. Results are reported as facts ("reachable" / "unreachable" /
"not_configured"); they are not used for any detection or response decision.
"""

from __future__ import annotations

import time
from typing import Any

from rdp_common.settings import AppConfig

_PROBE_TIMEOUT_SECONDS = 2


def _result(status: str, started: float, detail: str | None = None) -> dict[str, Any]:
    return {
        "status": status,
        "latency_ms": round((time.perf_counter() - started) * 1000, 1),
        "detail": detail,
    }


def check_database(config: AppConfig) -> dict[str, Any]:
    started = time.perf_counter()
    if not config.database_url:
        return _result("not_configured", started, "No database URL is configured.")
    try:
        from sqlalchemy import create_engine, text

        connect_args: dict[str, Any] = {}
        if config.database_url.startswith("postgresql"):
            connect_args["connect_timeout"] = _PROBE_TIMEOUT_SECONDS
        engine = create_engine(config.database_url, connect_args=connect_args, pool_pre_ping=False)
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        finally:
            engine.dispose()
        return _result("reachable", started)
    except Exception as exc:  # noqa: BLE001 - any failure means "unreachable" for a health probe
        return _result("unreachable", started, type(exc).__name__)


def check_redis(config: AppConfig) -> dict[str, Any]:
    started = time.perf_counter()
    if not config.redis_url:
        return _result("not_configured", started, "No Redis URL is configured.")
    try:
        import redis

        client = redis.Redis.from_url(
            config.redis_url,
            socket_connect_timeout=_PROBE_TIMEOUT_SECONDS,
            socket_timeout=_PROBE_TIMEOUT_SECONDS,
        )
        try:
            client.ping()
        finally:
            client.close()
        return _result("reachable", started)
    except Exception as exc:  # noqa: BLE001
        return _result("unreachable", started, type(exc).__name__)


def build_dependency_health(config: AppConfig) -> dict[str, Any]:
    database = check_database(config)
    redis_status = check_redis(config)
    hmac = {
        "status": "configured" if config.hmac_secret else "not_configured",
        "latency_ms": 0.0,
        "detail": None if config.hmac_secret else "RDP_ENVELOPE_HMAC_SECRET is not set; stream events cannot be verified.",
    }
    overall = "ok" if database["status"] == "reachable" and redis_status["status"] == "reachable" else "degraded"
    return {"status": overall, "database": database, "redis": redis_status, "hmac": hmac}
