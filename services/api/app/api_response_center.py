"""Read and open automated threat-response cases. Success is never taken from the client."""

from __future__ import annotations

import json
import os
import queue
import secrets
from collections.abc import Iterator
from typing import Literal
from uuid import UUID

from fastapi import Request, APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from engine.response.center import (
    acknowledge_alert,
    confirm_restore,
    get_case,
    list_cases,
    open_threat_response,
    request_containment,
)
from engine.response.evidence import EndpointObservation, FileObservation, ResponseEvidence
from engine.response.firewall import WindowsDefenderFirewall
from engine.response.hub import HUB
from rdp_common.schemas.risk import RiskScore
from services.api.app.db.session import create_db_engine, session_factory
from services.api.app.settings import get_settings

router = APIRouter(prefix="/api/response/center")


def get_center_session() -> Iterator[Session]:
    settings = get_settings()
    factory = session_factory(create_db_engine(settings))
    session = factory()
    try:
        yield session
    finally:
        session.close()


class EvaluateRequest(BaseModel):
    score: RiskScore
    files: list[FileObservation] = Field(default_factory=list)
    endpoints: list[EndpointObservation] = Field(default_factory=list)
    authorized: bool = False
    execute: bool = False


class RestoreRequest(BaseModel):
    path: str = Field(min_length=1)
    confirm: bool = False
    replace_existing: bool = False


class ContainmentRequest(BaseModel):
    confirm: Literal[True]


def require_operator_token(authorization: str | None = Header(default=None)) -> None:
    # With role-based sign-in enabled, a signed-in administrator is the operator.
    from services.api.app.auth import auth_required, decode_token

    if auth_required():
        _scheme, _sep, supplied_token = (authorization or "").partition(" ")
        claims = decode_token(supplied_token) if supplied_token else None
        if claims and claims.get("role") == "admin":
            return
    expected = os.environ.get("RDP_RESPONSE_TOKEN", "")
    if not expected:
        raise HTTPException(status_code=403, detail="Operator response authorization is not configured.")
    scheme, separator, supplied = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not separator or not supplied:
        raise HTTPException(status_code=401, detail="A valid operator bearer token is required.")
    if not secrets.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
        raise HTTPException(status_code=401, detail="Invalid operator bearer token.")


def _server_allows_real(requested_authorized: bool, requested_execute: bool) -> tuple[bool, bool]:
    """Client flags cannot bypass server dry-run, authorization, or enforcement settings."""

    settings = get_settings()
    response = settings.response
    allowed = bool(
        requested_authorized
        and requested_execute
        and response.automatic_enforcement
        and not response.dry_run
        and not response.authorization_required
    )
    return allowed, allowed


@router.get("/cases")
def read_cases(
    popup_only: bool = Query(False),
    limit: int = Query(50, ge=1, le=200),
    session: Session = Depends(get_center_session),
) -> dict[str, object]:
    items = list_cases(session, popup_only=popup_only, limit=limit)
    return {"available": True, "items": items}


@router.get("/cases/{case_id}")
def read_case(case_id: UUID, session: Session = Depends(get_center_session)) -> dict[str, object]:
    payload = get_case(session, case_id)
    if payload is None:
        raise HTTPException(status_code=404, detail="response case not found")
    return payload


@router.post("/evaluate")
def evaluate_case(
    body: EvaluateRequest,
    _operator: None = Depends(require_operator_token),
    session: Session = Depends(get_center_session),
) -> dict[str, object]:
    authorized, execute = _server_allows_real(body.authorized, body.execute)
    evidence = ResponseEvidence(files=body.files, endpoints=body.endpoints)
    try:
        payload = open_threat_response(
            body.score,
            evidence,
            config=get_settings().response,
            session=session,
            authorized=authorized,
            execute=execute,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return payload


@router.post("/cases/{case_id}/contain")
def contain_case(
    case_id: UUID,
    body: ContainmentRequest,
    request: Request,
    _operator: None = Depends(require_operator_token),
    session: Session = Depends(get_center_session),
) -> dict[str, object]:
    from services.api.app.standalone import is_standalone

    if is_standalone():
        from services.api.app.protection import contain_case as standalone_contain

        claims = getattr(request.state, "user", None) or {}
        try:
            return standalone_contain(session, case_id, operator=str(claims.get("sub") or "operator"))
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
    try:
        return request_containment(
            session,
            case_id,
            config=get_settings().response,
            authorized=True,
            firewall=WindowsDefenderFirewall(),
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/cases/{case_id}/acknowledge")
def acknowledge(case_id: UUID, session: Session = Depends(get_center_session)) -> dict[str, object]:
    try:
        return acknowledge_alert(session, case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/cases/{case_id}/restore")
def restore(
    case_id: UUID,
    body: RestoreRequest,
    _operator: None = Depends(require_operator_token),
    session: Session = Depends(get_center_session),
) -> dict[str, object]:
    try:
        return confirm_restore(
            session,
            case_id,
            path=body.path,
            confirm=body.confirm,
            replace_existing=body.replace_existing,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.get("/stream")
def stream_cases(once: bool = Query(False), session: Session = Depends(get_center_session)) -> StreamingResponse:
    """Server-Sent Events. `once` returns the persisted snapshot for reconnect tests."""

    snapshot = list_cases(session, popup_only=True, limit=20)

    def generate() -> Iterator[str]:
        for item in snapshot:
            yield f"event: case\ndata: {json.dumps(item)}\n\n"
        if once:
            return
        subscriber = HUB.subscribe()
        try:
            while True:
                try:
                    item = subscriber.get(timeout=15)
                except queue.Empty:
                    yield ": keepalive\n\n"
                    continue
                yield f"event: case\ndata: {json.dumps(item)}\n\n"
        finally:
            HUB.unsubscribe(subscriber)

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )
