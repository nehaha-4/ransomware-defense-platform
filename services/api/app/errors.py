"""Consistent JSON error responses for the API.

Without these handlers an unreachable database surfaced as an unstructured
500 error. The dashboard expects JSON with an ``available`` flag, so storage
outages are reported as 503 with a short, non-sensitive explanation.
"""

from __future__ import annotations

import logging
import uuid

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError, SQLAlchemyError

logger = logging.getLogger("rdp.api.errors")


def _error(status_code: int, code: str, detail: str, request_id: str) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"available": False, "error": code, "detail": detail, "request_id": request_id},
        headers={"X-Request-ID": request_id},
    )


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(OperationalError)
    async def _database_unavailable(request: Request, exc: OperationalError) -> JSONResponse:
        request_id = uuid.uuid4().hex[:12]
        logger.warning("database unavailable for %s %s [%s]: %s", request.method, request.url.path, request_id, exc.orig)
        return _error(
            503,
            "database_unavailable",
            "The PostgreSQL database is not reachable. Start it (docker compose up -d postgres) and apply migrations.",
            request_id,
        )

    @app.exception_handler(SQLAlchemyError)
    async def _database_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        request_id = uuid.uuid4().hex[:12]
        logger.exception("database error for %s %s [%s]", request.method, request.url.path, request_id)
        return _error(500, "database_error", "A database error occurred. See the API log for the request id.", request_id)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        request_id = uuid.uuid4().hex[:12]
        logger.exception("unhandled error for %s %s [%s]", request.method, request.url.path, request_id)
        return _error(500, "internal_error", "An unexpected error occurred. See the API log for the request id.", request_id)
