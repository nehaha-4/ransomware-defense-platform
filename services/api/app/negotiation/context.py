"""Incident context for the simulator.

Reads existing incident and risk-event rows. When none is selected, returns a
fixed demo scenario so the exercise can still run.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy import create_engine, select as sa_select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, selectinload

from rdp_common.settings import AppConfig
from services.api.app.db.models import Incident, RiskEvent
from services.api.app.db.session import session_factory
from services.api.app.negotiation.errors import InvalidIdentifier, ScenarioNotFound
from services.api.app.negotiation.models import ScenarioOption, ScenarioSummary
from services.api.app.negotiation.policy import demand_for_risk

_PATH = re.compile(r"([A-Za-z]:\\[^\s\"']+|/(?:[\w.-]+/)+[\w.-]+)")
_EXFIL = re.compile(r"exfil|upload|data theft|stolen", re.I)


def demo_scenario() -> ScenarioSummary:
    return ScenarioSummary(
        source="demo",
        title="Demo: finance file server encryption",
        host_id="demo-host-01",
        risk_level=82,
        risk_label="critical",
        affected_files=["invoices-2026.xlsx", "payroll.db", "contracts.zip"],
        entropy_summary="Exercise entropy peak 7.81 on rewritten office files (0-8 scale).",
        network_indicators=["outbound connection to 203.0.113.50:443 (documentation address, not a live indicator)"],
        suspected_exfiltration=True,
        detection_confidence=0.74,
        contributing_signals=["high_entropy_file_activity", "unusual_network"],
        notes=(
            "Controlled demo scenario. No live host is affected. "
            "The ransom figures are exercise values, not a demand received by this system."
        ),
    )


def resolve_scenario(
    config: AppConfig,
    incident_id: str | None,
    risk_event_id: str | None,
) -> tuple[ScenarioSummary, int, int]:
    if not incident_id and not risk_event_id:
        scenario = demo_scenario()
        return scenario, 50_000, 48

    incident_uuid = _parse_uuid(incident_id, "incident_id") if incident_id else None
    risk_uuid = _parse_uuid(risk_event_id, "risk_event_id") if risk_event_id else None
    try:
        scenario = _load(config, incident_uuid, risk_uuid)
    except (ScenarioNotFound, InvalidIdentifier):
        raise
    except SQLAlchemyError as exc:
        raise ScenarioNotFound("The incident database could not be read. Start a demo scenario instead.") from exc
    demand, deadline = demand_for_risk(scenario.risk_level)
    return scenario, demand, deadline


def list_scenarios(config: AppConfig) -> tuple[list[ScenarioOption], str | None]:
    demo = demo_scenario()
    options = [
        ScenarioOption(
            kind="demo",
            id=None,
            label="Demo scenario (no live incident)",
            scenario=demo,
        )
    ]
    try:
        options.extend(_list_from_db(config))
    except SQLAlchemyError:
        return options, "Incident database is unavailable. The demo scenario can still be used."
    return options, None


def _parse_uuid(value: str, field_name: str) -> UUID:
    try:
        return UUID(value)
    except ValueError as exc:
        raise InvalidIdentifier(f"{field_name} must be a UUID.") from exc


def _load(config: AppConfig, incident_id: UUID | None, risk_event_id: UUID | None) -> ScenarioSummary:
    with _session(config) as session:
        if risk_event_id is not None:
            row = session.get(RiskEvent, risk_event_id)
            if row is None:
                raise ScenarioNotFound("No risk event exists with that id.")
            if incident_id is not None and row.incident_id != incident_id:
                raise ScenarioNotFound("That risk event is not attached to the selected incident.")
            incident = session.get(Incident, row.incident_id) if row.incident_id else None
            return _from_risk_event(row, incident)
        assert incident_id is not None
        incident = session.execute(
            sa_select(Incident).where(Incident.id == incident_id).options(selectinload(Incident.risk_events))
        ).scalar_one_or_none()
        if incident is None:
            raise ScenarioNotFound("No incident exists with that id.")
        return _from_incident(incident)


def _list_from_db(config: AppConfig) -> list[ScenarioOption]:
    options: list[ScenarioOption] = []
    with _session(config) as session:
        incidents = session.execute(
            sa_select(Incident).options(selectinload(Incident.risk_events)).order_by(Incident.created_at.desc()).limit(20)
        ).scalars().all()
        for incident in incidents:
            scenario = _from_incident(incident)
            options.append(
                ScenarioOption(
                    kind="incident",
                    id=str(incident.id),
                    label=f"Incident {incident.title} ({scenario.risk_label})",
                    scenario=scenario,
                )
            )
        events = session.execute(sa_select(RiskEvent).order_by(RiskEvent.created_at.desc()).limit(20)).scalars().all()
        for row in events:
            incident = session.get(Incident, row.incident_id) if row.incident_id else None
            scenario = _from_risk_event(row, incident)
            options.append(
                ScenarioOption(
                    kind="risk_event",
                    id=str(row.id),
                    label=f"Risk event {row.host_id} score {row.risk}",
                    scenario=scenario,
                )
            )
    return options


@contextmanager
def _session(config: AppConfig) -> Iterator[Session]:
    connect_args = {"connect_timeout": 3} if config.database_url.startswith("postgresql") else {}
    engine = create_engine(config.database_url, future=True, connect_args=connect_args)
    session = session_factory(engine)()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _from_incident(incident: Incident) -> ScenarioSummary:
    events = list(incident.risk_events or [])
    if not events:
        return ScenarioSummary(
            source="incident",
            incident_id=str(incident.id),
            title=incident.title,
            host_id=incident.host_id,
            risk_label="unknown",
            notes=incident.notes or "Incident has no linked risk events yet.",
        )
    primary = max(events, key=lambda item: item.risk)
    summary = _from_risk_event(primary, incident)
    summary.source = "incident"
    summary.incident_id = str(incident.id)
    summary.title = incident.title
    if incident.notes:
        summary.notes = incident.notes
    return summary


def _from_risk_event(row: RiskEvent, incident: Incident | None) -> ScenarioSummary:
    payload = row.payload or {}
    files, entropy, network, exfil = _extract(payload)
    label = _risk_label(row.risk)
    title = incident.title if incident else f"Risk event on {row.host_id}"
    notes = payload.get("explanation") if isinstance(payload.get("explanation"), str) else ""
    if incident and incident.notes:
        notes = incident.notes
    return ScenarioSummary(
        source="risk_event" if incident is None else "incident",
        incident_id=str(incident.id) if incident else (str(row.incident_id) if row.incident_id else None),
        risk_event_id=str(row.id),
        title=title,
        host_id=row.host_id,
        risk_level=int(row.risk),
        risk_label=label,
        affected_files=files,
        entropy_summary=entropy,
        network_indicators=network,
        suspected_exfiltration=exfil,
        detection_confidence=float(row.confidence) if row.confidence is not None else None,
        contributing_signals=[str(item) for item in (row.contributing_signals or [])][:12],
        notes=notes or "Context taken from the stored risk event. Ransom figures in the simulator are exercise values.",
    )


def _extract(payload: dict[str, Any]) -> tuple[list[str], str | None, list[str], bool | None]:
    files: list[str] = []
    entropy_parts: list[str] = []
    network: list[str] = []
    exfil: bool | None = None
    details = payload.get("signal_details") or []
    if not isinstance(details, list):
        details = []
    for item in details:
        if not isinstance(item, dict):
            continue
        signal = str(item.get("signal") or "")
        evidence = str(item.get("evidence") or "")
        blob = f"{signal} {evidence}".lower()
        extra = item.get("details") if isinstance(item.get("details"), dict) else {}
        if "entropy" in blob:
            entropy_parts.append(evidence or signal)
            for key in ("entropy_max", "entropy_mean"):
                if extra.get(key) is not None:
                    entropy_parts.append(f"{key}={extra.get(key)}")
        if "network" in blob or "remote" in blob:
            network.append(evidence or signal)
        if _EXFIL.search(blob):
            exfil = True
        for key, value in extra.items():
            if not isinstance(value, str):
                continue
            if "path" in key or "file" in key:
                files.append(value)
        files.extend(_PATH.findall(evidence))
    entropy = "; ".join(dict.fromkeys(part for part in entropy_parts if part)) or None
    return _unique(files, 6), entropy[:300] if entropy else None, _unique(network, 6), exfil


def _unique(values: list[str], limit: int) -> list[str]:
    seen: list[str] = []
    for value in values:
        cleaned = value.strip()
        if cleaned and cleaned not in seen:
            seen.append(cleaned[:240])
        if len(seen) >= limit:
            break
    return seen


def _risk_label(risk: int) -> str:
    if risk >= 75:
        return "critical"
    if risk >= 50:
        return "high"
    if risk >= 25:
        return "medium"
    return "low"
