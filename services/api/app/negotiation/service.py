"""Negotiation session orchestration.

The local model decides the attacker's reply and may propose state changes.
This service stores the session, checks those changes, and refuses operational content.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Iterator
from typing import Protocol
from uuid import uuid4

from pydantic import BaseModel, Field
from pydantic import ValidationError

from rdp_common.settings import AppConfig
from rdp_common.time import utcnow
from services.api.app.negotiation.context import list_scenarios, resolve_scenario
from services.api.app.negotiation.errors import (
    OllamaInvalidResponse,
    OllamaModelMissing,
    OllamaTimeout,
    OllamaUnavailable,
    SessionBusy,
    SessionClosed,
    SessionNotFound,
)
from services.api.app.negotiation.models import (
    NegotiationMessage,
    NegotiationSession,
    ScenarioList,
    ScenarioSummary,
    StatementAnalysis,
    ValidatedState,
)
from services.api.app.negotiation.policy import (
    apply_validated,
    demand_for_risk,
    compose_report,
    guard_recommendation,
    safety_notes,
    sanitize_dialogue,
    validate_model_state,
)
from services.api.app.negotiation.ollama_client import message_so_far, parse_json_object
from services.api.app.negotiation.prompts import (
    ANALYSIS_JSON_SCHEMA,
    ANALYSIS_SYSTEM_PROMPT,
    analysis_user_prompt,
    attacker_chat_messages,
    repair_chat_messages,
    report_chat_messages,
)
from services.api.app.negotiation.store import NegotiationStore

logger = logging.getLogger(__name__)

_SAFE_AVOID = [
    "Whether backups exist and where they are stored",
    "Whether the organization can or will pay",
    "Insurance coverage and policy limits",
    "Revenue, headcount, or how the incident was detected",
    "Credentials, architecture, and security tooling",
]


class LlmClient(Protocol):
    def ensure_ready(self) -> str: ...

    def complete_json(
        self,
        messages: list[dict[str, str]],
        *,
        format_schema: dict[str, object] | None = None,
        num_predict: int | None = None,
        purpose: str = "reply",
    ) -> dict[str, object]: ...


class StartRequest(BaseModel):
    incident_id: str | None = None
    risk_event_id: str | None = None
    defer_opening: bool = False
    # A scenario from the frontend library or the custom scenario builder.
    scenario: ScenarioSummary | None = None
    demand_usd: int | None = Field(default=None, ge=1_000, le=50_000_000)
    deadline_hours: int | None = Field(default=None, ge=6, le=336)


class MessageRequest(BaseModel):
    content: str = Field(min_length=1, max_length=4000)


class AnalyzeRequest(BaseModel):
    statement: str = Field(min_length=1, max_length=4000)
    session_id: str | None = None


class NegotiationService:
    def __init__(self, store: NegotiationStore, llm: LlmClient, config: AppConfig, model_name: str) -> None:
        self.store = store
        self.llm = llm
        self.config = config
        self.model_name = model_name
        self._turn_locks: dict[str, threading.Lock] = {}

    def ollama_status(self) -> dict[str, object]:
        model = self.llm.ensure_ready()
        warm = getattr(self.llm, "warm", None)
        if callable(warm):
            warm()
        return {"available": True, "model": model}

    def scenarios(self) -> ScenarioList:
        options, warning = list_scenarios(self.config)
        return ScenarioList(options=options, warning=warning)

    def start(self, request: StartRequest) -> NegotiationSession:
        started = time.perf_counter()
        session = self._build(request)
        if request.defer_opening:
            self.store.save(session)
            logger.info(
                "negotiation session ready session_id=%s source=%s elapsed=%.3fs",
                session.session_id,
                session.scenario.source,
                time.perf_counter() - started,
            )
            return session
        with self._turn(session.session_id):
            text, state = self._speak(session)
            _commit_attacker_turn(session, text, state, defender_text=None)
            session.updated_at = _now()
            self.store.save(session)
        logger.info(
            "negotiation started session_id=%s source=%s elapsed=%.3fs",
            session.session_id,
            session.scenario.source,
            time.perf_counter() - started,
        )
        return session

    def send(self, session_id: str, request: MessageRequest) -> NegotiationSession:
        with self._turn(session_id):
            return self._send_locked(session_id, request)

    def iter_opening(self, session_id: str) -> Iterator[dict[str, object]]:
        with self._turn(session_id):
            session = self._active(session_id)
            if any(message.role == "attacker" for message in session.messages):
                yield {"type": "done", "session": session.model_dump(mode="json")}
                return
            self.llm.ensure_ready()
            yield from self._stream_turn(session, defender_text=None)

    def iter_message(self, session_id: str, request: MessageRequest) -> Iterator[dict[str, object]]:
        with self._turn(session_id):
            session = self._active(session_id)
            self.llm.ensure_ready()
            pending = session.model_copy(deep=True)
            pending.messages.append(
                NegotiationMessage(
                    role="defender",
                    content=request.content.strip(),
                    round=pending.current_round + 1,
                    created_at=_now(),
                )
            )
            yield from self._stream_turn(pending, defender_text=request.content)

    def end(self, session_id: str) -> NegotiationSession:
        session = self._require(session_id)
        if session.status == "ended" and session.report is not None:
            return session
        raw = self._debrief(session)
        session.status = "ended"
        session.report = compose_report(session, raw)
        session.outcome = session.report.outcome
        session.updated_at = _now()
        self.store.save(session)
        logger.info("negotiation ended session_id=%s rounds=%s", session.session_id, session.current_round)
        return session

    def get(self, session_id: str) -> NegotiationSession:
        return self._require(session_id)

    def analyze(self, request: AnalyzeRequest) -> StatementAnalysis:
        model = self.llm.ensure_ready()
        session = self._require(request.session_id) if request.session_id else None
        raw = self.llm.complete_json(
            [
                {"role": "system", "content": ANALYSIS_SYSTEM_PROMPT},
                {"role": "user", "content": analysis_user_prompt(request.statement, session)},
            ],
            format_schema=ANALYSIS_JSON_SCHEMA,
            num_predict=getattr(self.llm, "analysis_num_predict", None),
            purpose="analysis",
        )
        return _analysis(raw, model or self.model_name)

    def _speak(self, session: NegotiationSession) -> tuple[str, ValidatedState]:
        try:
            raw = self._attacker_json(session, repair=False)
            text = _attacker_text(raw)
        except OllamaInvalidResponse:
            logger.info("negotiation reply was unusable; asking the model once more")
            raw = self._attacker_json(session, repair=True)
            text = _attacker_text(raw)
        return text, validate_model_state(session, raw)

    def _attacker_json(self, session: NegotiationSession, *, repair: bool) -> dict[str, object]:
        messages = repair_chat_messages(session) if repair else attacker_chat_messages(session)
        return self.llm.complete_json(messages)

    def _debrief(self, session: NegotiationSession) -> dict[str, object] | None:
        try:
            self.llm.ensure_ready()
            return self.llm.complete_json(
                report_chat_messages(session),
                num_predict=getattr(self.llm, "analysis_num_predict", None),
                purpose="analysis",
            )
        except (OllamaInvalidResponse, OllamaModelMissing, OllamaTimeout, OllamaUnavailable, ValueError):
            logger.warning("negotiation debrief unavailable session_id=%s", session.session_id, exc_info=True)
            return None

    def _require(self, session_id: str) -> NegotiationSession:
        session = self.store.get(session_id)
        if session is None:
            raise SessionNotFound("No negotiation session exists with that id.")
        return session

    def _active(self, session_id: str) -> NegotiationSession:
        session = self._require(session_id)
        if session.status != "active":
            raise SessionClosed("This negotiation has ended. Start a new session to continue training.")
        return session

    def _build(self, request: StartRequest) -> NegotiationSession:
        ready_started = time.perf_counter()
        model = self.llm.ensure_ready()
        logger.info("negotiation ensure_ready elapsed=%.3fs", time.perf_counter() - ready_started)
        if request.scenario is not None and not (request.incident_id or request.risk_event_id):
            scenario = request.scenario
            if scenario.source not in ("library", "custom"):
                scenario = scenario.model_copy(update={"source": "custom"})
            default_demand, default_deadline = demand_for_risk(scenario.risk_level)
            demand = request.demand_usd or default_demand
            deadline = request.deadline_hours or default_deadline
        else:
            scenario, demand, deadline = resolve_scenario(self.config, request.incident_id, request.risk_event_id)
        now = _now()
        return NegotiationSession(
            session_id=str(uuid4()),
            incident_id=scenario.incident_id,
            risk_event_id=scenario.risk_event_id,
            scenario=scenario,
            initial_demand_usd=demand,
            current_demand_usd=demand,
            deadline_hours=deadline,
            ollama_model=model or self.model_name,
            created_at=now,
            updated_at=now,
        )

    def _send_locked(self, session_id: str, request: MessageRequest) -> NegotiationSession:
        started = time.perf_counter()
        session = self._active(session_id)
        self.llm.ensure_ready()
        pending = session.model_copy(deep=True)
        pending.messages.append(
            NegotiationMessage(
                role="defender",
                content=request.content.strip(),
                round=pending.current_round + 1,
                created_at=_now(),
            )
        )
        text, state = self._speak(pending)
        for note in safety_notes(request.content):
            if note not in state.new_disclosures:
                state.new_disclosures.append(note)
        _commit_attacker_turn(pending, text, state, defender_text=request.content)
        pending.updated_at = _now()
        self.store.save(pending)
        logger.info(
            "negotiation turn session_id=%s round=%s tactic=%s elapsed=%.3fs",
            pending.session_id,
            pending.current_round,
            state.tactic,
            time.perf_counter() - started,
        )
        return pending

    def _stream_turn(self, session: NegotiationSession, *, defender_text: str | None) -> Iterator[dict[str, object]]:
        started = time.perf_counter()
        first_token: float | None = None
        stream = getattr(self.llm, "stream_json", None)
        raw: dict[str, object] | None = None
        for repair in (False, True):
            messages = repair_chat_messages(session) if repair else attacker_chat_messages(session)
            if repair:
                yield {"type": "reset"}
            try:
                if not callable(stream):
                    raw = self.llm.complete_json(messages, purpose="reply")
                    text = _attacker_text(raw)
                    if first_token is None:
                        first_token = time.perf_counter()
                    yield {"type": "delta", "text": text}
                else:
                    buffer = ""
                    emitted = 0
                    for piece in stream(messages, purpose="reply"):
                        buffer += piece
                        current = message_so_far(buffer)
                        if len(current) > emitted:
                            if first_token is None:
                                first_token = time.perf_counter()
                            yield {"type": "delta", "text": current[emitted:]}
                            emitted = len(current)
                    raw = parse_json_object(buffer)
                    _attacker_text(raw)
                state = validate_model_state(session, raw)
                break
            except OllamaInvalidResponse:
                raw = None
                if repair:
                    raise
                logger.info("negotiation reply was unusable; asking the model once more")
        if raw is None:
            raise OllamaInvalidResponse("Ollama returned a response the simulator could not use. Try again.")
        text = _attacker_text(raw)
        if defender_text is not None:
            for note in safety_notes(defender_text):
                if note not in state.new_disclosures:
                    state.new_disclosures.append(note)
        _commit_attacker_turn(session, text, state, defender_text=defender_text)
        session.updated_at = _now()
        self.store.save(session)
        logger.info(
            "negotiation stream session_id=%s round=%s first_token=%.3fs elapsed=%.3fs",
            session.session_id,
            session.current_round,
            (first_token - started) if first_token is not None else -1,
            time.perf_counter() - started,
        )
        yield {"type": "done", "session": session.model_dump(mode="json")}

    def _turn(self, session_id: str) -> threading.Lock:
        lock = self._turn_locks.setdefault(session_id, threading.Lock())
        if not lock.acquire(blocking=False):
            raise SessionBusy("A reply is already being generated for this negotiation.")
        return _HeldLock(lock)


def _commit_attacker_turn(
    session: NegotiationSession,
    text: str,
    state: ValidatedState,
    defender_text: str | None,
) -> None:
    if defender_text is not None:
        session.current_round += 1
    apply_validated(session, state)
    session.messages.append(
        NegotiationMessage(
            role="attacker",
            content=text,
            round=session.current_round,
            created_at=_now(),
        )
    )


def _attacker_text(raw: dict[str, object]) -> str:
    message = raw.get("message") or raw.get("response")
    if not isinstance(message, str) or not message.strip():
        raise OllamaInvalidResponse("Ollama returned a response the simulator could not use. Try again.")
    return sanitize_dialogue(message)


def _analysis(raw: dict[str, object], model: str) -> StatementAnalysis:
    candidate = raw
    for wrapper in ("analysis", "result", "data", "output"):
        nested = candidate.get(wrapper)
        if isinstance(nested, dict):
            candidate = nested
            break

    normalized: dict[str, object] = {
        "attacker_tactic": _first_value(candidate, "attacker_tactic", "tactic"),
        "threat_type": _first_value(candidate, "threat_type", "threat"),
        "severity": _normalized_enum(candidate.get("severity")),
        "negotiation_pressure": _normalized_enum(
            _first_value(candidate, "negotiation_pressure", "pressure")
        ),
        "recommended_defensive_action": _first_value(
            candidate, "recommended_defensive_action", "defensive_action"
        ),
        "avoid_revealing": _avoid_list(
            _first_value(candidate, "avoid_revealing", "do_not_reveal")
        ),
        "recommended_response": _first_value(candidate, "recommended_response", "response"),
        "explanation": _first_value(candidate, "explanation", "summary"),
        "ollama_model": model,
    }
    for field in ("attacker_tactic", "threat_type", "recommended_defensive_action", "recommended_response", "explanation"):
        value = normalized[field]
        if isinstance(value, str):
            normalized[field] = value.strip()
    for field, limit in (("attacker_tactic", 200), ("threat_type", 200), ("explanation", 2000)):
        value = normalized[field]
        if isinstance(value, str):
            normalized[field] = value[:limit]
    for field in ("recommended_defensive_action", "recommended_response"):
        value = normalized[field]
        if isinstance(value, str):
            normalized[field] = guard_recommendation(value)

    try:
        return StatementAnalysis.model_validate(normalized)
    except ValidationError as exc:
        logger.warning(
            "Ollama analysis failed StatementAnalysis validation: %s",
            exc.errors(include_input=False),
        )
        raise OllamaInvalidResponse(
            "Ollama returned an analysis that did not match the required schema. Check the server diagnostics and try again."
        ) from exc


def _first_value(data: dict[str, object], *keys: str) -> object:
    for key in keys:
        if key in data:
            return data[key]
    return None


def _normalized_enum(value: object) -> object:
    return value.strip().lower() if isinstance(value, str) else value


def _avoid_list(value: object) -> list[str]:
    items: list[str] = []
    if isinstance(value, str) and value.strip():
        items.append(value.strip())
    elif isinstance(value, list):
        items.extend(str(item).strip() for item in value if str(item).strip())
    for item in _SAFE_AVOID:
        if item not in items:
            items.append(item)
    return items[:8]


def _now() -> str:
    return utcnow().isoformat()


class _HeldLock:
    def __init__(self, lock: threading.Lock) -> None:
        self._lock = lock

    def __enter__(self) -> threading.Lock:
        return self._lock

    def __exit__(self, *_exc: object) -> None:
        self._lock.release()
