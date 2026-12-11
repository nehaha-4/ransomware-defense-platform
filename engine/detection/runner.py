"""Live detection worker for signed filesystem, host, and network telemetry."""

from __future__ import annotations

import logging
import os
import socket
import time
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from engine.bus import RedisStreamBus
from engine.detection.pipeline import evaluate_feature_vector
from engine.features.assembler import FeatureVector, assemble_all_architecture_windows, entity_key_for
from engine.features.windows import ARCHITECTURE_WINDOWS, tumbling_window
from rdp_common.enums import EventKind
from rdp_common.schemas.events import EventEnvelope
from rdp_common.settings import AppConfig, load_config
from services.api.app.db.session import create_db_engine, session_factory

logger = logging.getLogger(__name__)

CONSUMED_KINDS = (EventKind.FILE, EventKind.HOST, EventKind.NETWORK)
WINDOW_LATENESS = timedelta(seconds=1)
# Keep events until the 5-minute window can be scored, plus a grace period so a
# slow loop does not drop the earliest event in that window before finalization.
WINDOW_GRACE = timedelta(seconds=30)
BUFFER_RETENTION = timedelta(minutes=5) + WINDOW_LATENESS + WINDOW_GRACE


def _consumer_name() -> str:
    return f"{socket.gethostname()}-detection-{os.getpid()}-{uuid4().hex[:8]}"


def _vector_key(vector: FeatureVector) -> tuple[str, str | None, int | None, str, str]:
    return (
        vector.host_id,
        vector.process_guid,
        vector.pid,
        vector.window_name.value,
        vector.window_start.isoformat(),
    )


def _is_closed(vector: FeatureVector, now: datetime) -> bool:
    return vector.window_end <= now - WINDOW_LATENESS


def dedupe_envelopes(envelopes: Iterable[EventEnvelope]) -> list[EventEnvelope]:
    """Keep the first copy of each event id. A repeat does not add activity."""

    seen: set[object] = set()
    unique: list[EventEnvelope] = []
    for envelope in envelopes:
        if envelope.event_id in seen:
            continue
        seen.add(envelope.event_id)
        unique.append(envelope)
    return unique


def _window_key(envelope: EventEnvelope, name) -> tuple[str, str | None, int | None, str, str]:
    window = tumbling_window(envelope.timestamp, name)
    entity = entity_key_for(envelope, window)
    return (
        entity.host_id,
        entity.process_guid,
        entity.pid,
        window.name.value,
        window.start.isoformat(),
    )


def event_still_needed(envelope: EventEnvelope, scored: set[tuple[str, str | None, int | None, str, str]], now: datetime) -> bool:
    """True while any of the event's windows is still open or waiting to be scored."""

    for name in ARCHITECTURE_WINDOWS:
        window = tumbling_window(envelope.timestamp, name)
        if _window_key(envelope, name) in scored:
            continue
        if now <= window.end + WINDOW_LATENESS + WINDOW_GRACE:
            return True
    return False


def _retain_and_ack(
    bus: RedisStreamBus,
    buffers: list[EventEnvelope],
    kind: EventKind,
    messages: Iterable[tuple[str, EventEnvelope]],
) -> int:
    count = 0
    for message_id, envelope in messages:
        buffers.append(envelope)
        try:
            bus.ack(kind, message_id)
        except Exception:
            logger.exception("failed to ACK %s event id=%s after buffering", kind.value, message_id)
            continue
        count += 1
    return count


def _score_closed_vectors(
    *,
    envelopes: list[EventEnvelope],
    scored: set[tuple[str, str | None, int | None, str, str]],
    config: AppConfig,
    bus: RedisStreamBus,
    session_factory_for_engine,
    persist_errors: list[str] | None = None,
    now: datetime | None = None,
) -> list:
    """Score closed windows with the live pipeline. Returns the RiskScore objects."""
    now = now or datetime.now(timezone.utc)
    vectors = assemble_all_architecture_windows(dedupe_envelopes(envelopes))
    scores = []
    if session_factory_for_engine is None:
        if persist_errors is not None:
            persist_errors.append("no database session; risk score was not persisted")
        for vector in vectors:
            key = _vector_key(vector)
            if key in scored or not _is_closed(vector, now):
                continue
            score = evaluate_feature_vector(vector, config=config, persist=False, publish=False)
            scored.add(key)
            scores.append(score)
        return scores
    with session_factory_for_engine() as session:
        for vector in vectors:
            key = _vector_key(vector)
            if key in scored or not _is_closed(vector, now):
                continue
            logger.info(
                "scoring window host=%s process_guid=%s pid=%s window=%s start=%s",
                vector.host_id,
                vector.process_guid,
                vector.pid,
                vector.window_name.value,
                vector.window_start.isoformat(),
            )
            try:
                score = evaluate_feature_vector(
                    vector,
                    config=config,
                    bus=bus,
                    session=session,
                    publish=True,
                    persist=True,
                )
                session.commit()
            except Exception as exc:
                session.rollback()
                logger.exception("failed scoring window key=%s", key)
                if persist_errors is not None:
                    persist_errors.append(f"{type(exc).__name__}: {exc}")
                try:
                    score = evaluate_feature_vector(vector, config=config, persist=False, publish=False)
                except Exception:
                    logger.exception("in-memory rescore failed key=%s", key)
                    continue
            else:
                _open_threat_response(config, session_factory_for_engine, score, envelopes)
            scored.add(key)
            scores.append(score)
            logger.info(
                "scored window host=%s process_guid=%s pid=%s window=%s risk=%s triggered_rules=%s",
                vector.host_id,
                vector.process_guid,
                vector.pid,
                vector.window_name.value,
                score.risk,
                score.contributing_signals,
            )
    return scores


def _open_threat_response(config: AppConfig, make_session, score, envelopes: list[EventEnvelope]) -> None:
    """Open a response case from the score and the source events that produced it."""

    if score.risk < config.response.popup_min_risk:
        return
    try:
        from engine.response.center import open_threat_response
        from engine.response.evidence import evidence_from_envelopes

        evidence = evidence_from_envelopes(score, envelopes)
        response = config.response
        # Real host changes stay off unless the operator turned enforcement on
        # and explicitly disabled the authorization hold.
        real_allowed = bool(
            response.automatic_enforcement and not response.dry_run and not response.authorization_required
        )
        with make_session() as session:
            open_threat_response(
                score,
                evidence,
                config=response,
                session=session,
                authorized=real_allowed,
                execute=real_allowed,
            )
    except Exception:
        logger.exception("threat response center failed for risk event %s", score.event_id)


def _prune_buffer(
    envelopes: list[EventEnvelope],
    scored: set[tuple[str, str | None, int | None, str, str]],
    now: datetime,
) -> None:
    envelopes[:] = [envelope for envelope in dedupe_envelopes(envelopes) if event_still_needed(envelope, scored, now)]


def run(config: AppConfig | None = None) -> None:
    """Run the live detection loop until interrupted."""

    config = config or load_config()
    if not config.hmac_secret:
        raise RuntimeError("RDP_ENVELOPE_HMAC_SECRET must be set for the live detection worker")
    bus = RedisStreamBus.from_config(config)
    for kind in CONSUMED_KINDS:
        bus.ensure_group(kind)

    engine = create_db_engine(config)
    make_session = session_factory(engine)
    consumer = _consumer_name()
    buffers: list[EventEnvelope] = []
    scored: set[tuple[str, str | None, int | None, str, str]] = set()
    logger.info("live detection worker started consumer=%s group=%s", consumer, config.consumer_group)

    while True:
        consumed = {kind: 0 for kind in CONSUMED_KINDS}
        for kind in CONSUMED_KINDS:
            try:
                messages = bus.consume(kind, consumer=consumer, count=100, block_ms=100)
                consumed[kind] = _retain_and_ack(bus, buffers, kind, messages)
            except Exception:
                logger.exception("failed consuming %s events; continuing", kind.value)

        for kind in CONSUMED_KINDS:
            if consumed[kind]:
                logger.info("consumed %s %s events", consumed[kind], kind.value)

        if buffers:
            _score_closed_vectors(
                envelopes=buffers,
                scored=scored,
                config=config,
                bus=bus,
                session_factory_for_engine=make_session,
            )
            _prune_buffer(buffers, scored, datetime.now(timezone.utc))

        if not any(consumed.values()):
            time.sleep(0.1)


def drain_closed_windows(
    bus: RedisStreamBus,
    config: AppConfig,
    *,
    session_factory_for_engine=None,
    group: str | None = None,
    max_rounds: int = 30,
    block_ms: int = 50,
    include=None,
    finalize_timeout: timedelta | None = None,
    clock=None,
    sleeper=None,
) -> tuple[list[EventEnvelope], list, list[str]]:
    """Consume currently available stream messages and score closed windows.

    Uses the same consumer, assembler, and ``evaluate_feature_vector`` path as
    the live worker. A separate consumer group avoids stealing messages from
    ``rdp-engine`` when that worker is already running.
    """

    consumer_group = group or f"{config.consumer_group}-simulation"
    for kind in CONSUMED_KINDS:
        bus.ensure_group(kind, group=consumer_group)
    consumer = _consumer_name()
    buffers: list[EventEnvelope] = []
    scored: set[tuple[str, str | None, int | None, str, str]] = set()
    persist_errors: list[str] = []
    scores: list = []
    for _round in range(max_rounds):
        got = False
        for kind in CONSUMED_KINDS:
            messages = bus.consume(
                kind,
                consumer=consumer,
                group=consumer_group,
                count=200,
                block_ms=block_ms,
            )
            if messages:
                got = True
            _retain_and_ack(bus, buffers, kind, messages)
        if not got:
            break
    if include is not None:
        buffers = [envelope for envelope in buffers if include(envelope)]
    clock = clock or (lambda: datetime.now(timezone.utc))
    sleeper = sleeper or time.sleep
    deadline = None if finalize_timeout is None else time.monotonic() + finalize_timeout.total_seconds()
    while True:
        scores.extend(
            _score_closed_vectors(
                envelopes=buffers,
                scored=scored,
                config=config,
                bus=bus,
                session_factory_for_engine=session_factory_for_engine,
                persist_errors=persist_errors,
                now=clock(),
            )
        )
        if deadline is None or not _open_windows(buffers, scored, clock()):
            break
        if time.monotonic() >= deadline:
            break
        wait = _seconds_until_next_close(buffers, scored, clock())
        sleeper(min(max(wait, 0.05), 1.0))
    return buffers, scores, persist_errors


def _open_windows(
    envelopes: list[EventEnvelope],
    scored: set[tuple[str, str | None, int | None, str, str]],
    now: datetime,
) -> list[str]:
    """Windows that still contain events and have not reached end plus lateness."""

    labels: list[str] = []
    seen: set[str] = set()
    for envelope in dedupe_envelopes(envelopes):
        for name in ARCHITECTURE_WINDOWS:
            window = tumbling_window(envelope.timestamp, name)
            label = f"{window.name.value}:{window.start.isoformat()}"
            if label in seen or _window_key(envelope, name) in scored:
                continue
            if window.end <= now - WINDOW_LATENESS:
                continue
            seen.add(label)
            labels.append(label)
    return labels


def _seconds_until_next_close(
    envelopes: list[EventEnvelope],
    scored: set[tuple[str, str | None, int | None, str, str]],
    now: datetime,
) -> float:
    ends: list[datetime] = []
    for envelope in dedupe_envelopes(envelopes):
        for name in ARCHITECTURE_WINDOWS:
            window = tumbling_window(envelope.timestamp, name)
            if _window_key(envelope, name) in scored:
                continue
            if window.end > now - WINDOW_LATENESS:
                ends.append(window.end + WINDOW_LATENESS)
    if not ends:
        return 0.0
    return max((min(ends) - now).total_seconds(), 0.0)


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    run()
    return 0


if __name__ == "__main__":
    main()
