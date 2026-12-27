"""FastAPI application for the ransomware detection and prevention system."""

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from services.api.app.dependencies_health import build_dependency_health
from services.api.app.errors import register_error_handlers
from services.api.app.health import build_health
from services.api.app.settings import get_settings
from services.api.app.api_detections import router as detections_router
from services.api.app.api_audit import router as audit_router
from services.api.app.api_streams import router as streams_router
from services.api.app.api_negotiation import router as negotiation_router
from services.api.app.api_response_center import router as response_center_router
from services.api.app.api_telemetry import router as telemetry_router
from services.api.app.api_scanner import router as scanner_router
from services.api.app.auth import auth_middleware, auth_required, router as auth_router
from services.api.app.standalone import WORKER, init_database, is_standalone, warm_snapshots
from services.api.app.api_live import router as live_router
from services.api.app.live_monitor import LIVE
from services.api.app.api_packet_capture import (
    router as packet_capture_router,
    shutdown_packet_capture,
)
from engine.monitoring.net.packet_capture import PacketCaptureError, is_elevated

from services.api.app.api_extras import router as extras_router
from services.api.app.api_ml import router as ml_router
from services.api.app.backup import BACKUP
from services.api.app.canary import CANARY
from services.api.app.external_backup import EXTERNAL

logger = logging.getLogger(__name__)
APP_VERSION = "2.8.3"
FRONTEND_DIST = Path(__file__).resolve().parents[3] / "frontend" / "dist"


@asynccontextmanager
async def lifespan(_app: FastAPI):
    if is_standalone():
        init_database()
        warm_snapshots()
        WORKER.start()
        if os.environ.get("RDP_LIVE_MONITOR", "1") == "1":
            LIVE.start()
            BACKUP.start(LIVE.monitored_roots)
            CANARY.start()
            EXTERNAL.start()
        logger.info("standalone mode: SQLite database ready, folder detector started")
    yield
    if is_standalone():
        WORKER.stop()
        LIVE.stop()
        BACKUP.stop()
        CANARY.stop()
        EXTERNAL.stop()
    try:
        shutdown_packet_capture()
    except PacketCaptureError:
        logger.exception("packet capture did not stop cleanly during API shutdown")

app = FastAPI(
    title="Ransomware Defense Platform API",
    description=(
        "Ransomware detection and prevention API: telemetry, risk scoring, "
        "threat response, audit trail, live file scanner, role-based access "
        "and the defender negotiation simulator."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
)

register_error_handlers(app)
app.middleware("http")(auth_middleware)

app.include_router(auth_router)
app.include_router(detections_router)
app.include_router(audit_router)
app.include_router(streams_router)
app.include_router(negotiation_router)
app.include_router(response_center_router)
app.include_router(telemetry_router)
app.include_router(packet_capture_router)
app.include_router(scanner_router)
app.include_router(live_router)
app.include_router(ml_router)
app.include_router(extras_router)


@app.get("/health")
def health() -> dict[str, object]:
    payload = build_health(get_settings())
    payload["mode"] = "standalone" if is_standalone() else "distributed"
    payload["auth_required"] = auth_required()
    payload["version"] = APP_VERSION
    payload["background"] = os.environ.get("RDP_BACKGROUND") == "1"
    payload["administrator"] = is_elevated()
    return payload


@app.get("/health/dependencies")
def health_dependencies() -> dict[str, object]:
    """Reachability of the database, Redis and the HMAC secret (read-only probes)."""
    if is_standalone():
        from services.api.app.dependencies_health import check_database

        settings = get_settings()
        return {
            "status": "ok",
            "mode": "standalone",
            "database": {**check_database(settings), "detail": "Built-in SQLite database"},
            "redis": {"status": "not_required", "latency_ms": 0.0, "detail": "Standalone mode reads telemetry directly; Redis is not needed."},
            "hmac": {"status": "not_required", "latency_ms": 0.0, "detail": "Single process: no event bus to sign."},
            "detector": WORKER.status(),
        }
    return build_dependency_health(get_settings())


@app.get("/api/system/status")
def system_status() -> dict[str, object]:
    settings = get_settings()
    return {
        "mode": "standalone" if is_standalone() else "distributed",
        "database": "sqlite" if settings.database_url.startswith("sqlite") else "postgresql",
        "auth_required": auth_required(),
        "detector": WORKER.status() if is_standalone() else None,
        "prevention": {
            "dry_run": settings.response.dry_run,
            "automatic_enforcement": settings.response.automatic_enforcement,
            "authorization_required": settings.response.authorization_required,
        },
    }


# Serve the built dashboard from the same process (one URL, one window).
if FRONTEND_DIST.is_dir():
    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if full_path.startswith(("api/", "health", "docs", "openapi.json", "redoc")):
            raise HTTPException(status_code=404)
        candidate = (FRONTEND_DIST / full_path).resolve()
        if full_path and candidate.is_file() and FRONTEND_DIST in candidate.parents:
            # Hashed bundles under assets/ never change; everything else is re-checked.
            cache = "public, max-age=31536000, immutable" if full_path.startswith("assets/") else "no-cache"
            return FileResponse(candidate, headers={"Cache-Control": cache})
        # Always re-check index.html so an updated dashboard shows without a hard refresh.
        return FileResponse(FRONTEND_DIST / "index.html", headers={"Cache-Control": "no-cache, no-store, must-revalidate"})
