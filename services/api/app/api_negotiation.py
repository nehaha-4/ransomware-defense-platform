"""HTTP API for the defensive negotiation simulator."""

from __future__ import annotations

import json
from collections.abc import Iterator
from typing import NoReturn

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse

from rdp_common.settings import AppConfig
from services.api.app.negotiation.errors import NegotiationError
from services.api.app.negotiation.models import NegotiationSession, ScenarioList, StatementAnalysis
from services.api.app.negotiation.ollama_client import OllamaClient
from services.api.app.negotiation.service import AnalyzeRequest, MessageRequest, NegotiationService, StartRequest
from services.api.app.negotiation.store import get_store
from services.api.app.settings import get_settings

router = APIRouter(prefix="/api")


def get_negotiation_service(settings: AppConfig = Depends(get_settings)) -> NegotiationService:
    return NegotiationService(
        store=get_store(),
        llm=OllamaClient(settings.negotiation),
        config=settings,
        model_name=settings.negotiation.model,
    )


def _raise(exc: NegotiationError) -> NoReturn:
    raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": str(exc)}) from exc


@router.get("/negotiation/scenarios", response_model=ScenarioList)
def negotiation_scenarios(service: NegotiationService = Depends(get_negotiation_service)) -> ScenarioList:
    return service.scenarios()


@router.get("/negotiation/ollama")
def negotiation_ollama(service: NegotiationService = Depends(get_negotiation_service)) -> dict[str, object]:
    try:
        return service.ollama_status()
    except NegotiationError as exc:
        return {"available": False, "code": exc.code, "message": str(exc)}


def _event_stream(events: Iterator[dict[str, object]]) -> StreamingResponse:
    def generate() -> Iterator[str]:
        try:
            for event in events:
                yield f"data: {json.dumps(event)}\n\n"
        except NegotiationError as exc:
            payload = {"type": "error", "code": exc.code, "message": str(exc)}
            yield f"data: {json.dumps(payload)}\n\n"

    return StreamingResponse(
        generate(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


@router.post("/negotiation/sessions", response_model=NegotiationSession)
def start_negotiation(
    body: StartRequest,
    service: NegotiationService = Depends(get_negotiation_service),
) -> NegotiationSession:
    try:
        return service.start(body)
    except NegotiationError as exc:
        _raise(exc)


@router.get("/negotiation/sessions/{session_id}", response_model=NegotiationSession)
def get_negotiation(
    session_id: str,
    service: NegotiationService = Depends(get_negotiation_service),
) -> NegotiationSession:
    try:
        return service.get(session_id)
    except NegotiationError as exc:
        _raise(exc)


@router.post("/negotiation/sessions/{session_id}/opening/stream")
def stream_opening(
    session_id: str,
    service: NegotiationService = Depends(get_negotiation_service),
) -> StreamingResponse:
    return _event_stream(service.iter_opening(session_id))


@router.post("/negotiation/sessions/{session_id}/messages/stream")
def stream_defender_message(
    session_id: str,
    body: MessageRequest,
    service: NegotiationService = Depends(get_negotiation_service),
) -> StreamingResponse:
    return _event_stream(service.iter_message(session_id, body))


@router.post("/negotiation/sessions/{session_id}/messages", response_model=NegotiationSession)
def send_defender_message(
    session_id: str,
    body: MessageRequest,
    service: NegotiationService = Depends(get_negotiation_service),
) -> NegotiationSession:
    try:
        return service.send(session_id, body)
    except NegotiationError as exc:
        _raise(exc)


@router.post("/negotiation/sessions/{session_id}/end", response_model=NegotiationSession)
def end_negotiation(
    session_id: str,
    service: NegotiationService = Depends(get_negotiation_service),
) -> NegotiationSession:
    try:
        return service.end(session_id)
    except NegotiationError as exc:
        _raise(exc)


@router.post("/negotiation/analyze", response_model=StatementAnalysis)
def analyze_statement(
    body: AnalyzeRequest,
    service: NegotiationService = Depends(get_negotiation_service),
) -> StatementAnalysis:
    try:
        return service.analyze(body)
    except NegotiationError as exc:
        _raise(exc)
