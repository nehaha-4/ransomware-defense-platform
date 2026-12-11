"""Safety bounds and report assembly.

The language model decides how the fictional attacker reacts. This module
checks that a proposed state change is inside the exercise limits, strips
operational lines, and fills a debrief when the model omits a field.
"""

from __future__ import annotations

import logging
import re

from services.api.app.negotiation.errors import OllamaInvalidResponse
from services.api.app.negotiation.models import (
    LeakStatus,
    NegotiationReport,
    NegotiationSession,
    ValidatedState,
)

logger = logging.getLogger(__name__)

_MIN_DEMAND = 1000
_MIN_DEADLINE = 1
_MAX_DEADLINE = 168
_MAX_ESCALATION = 4
_LEAKS: set[str] = {"not_raised", "threatened", "escalated"}
_EFFECTIVENESS = {"low", "medium", "high"}
_DROP_LINE = re.compile(
    r"(\.onion|\bwallet address\b|seed phrase|private key|powershell|cmd\.exe|\bwget\b|\bcurl\b|mimikatz|https?://|bc1[a-z0-9]{20,}|0x[a-fA-F0-9]{40})",
    re.I,
)
_ANALYST_LINE = re.compile(
    r"([a-z]+(?:_[a-z0-9]+){1,}|detection confidence|entropy peak|0-8 scale|documentation address|suspected exfiltration|risk index|risk label)",
    re.I,
)
_UNSAFE_ADVICE = re.compile(
    r"\b(we will pay|we'll pay|sending (the )?payment|here is (our|the) wallet|password is|pay immediately|send (the )?bitcoin)\b",
    re.I,
)
_CREDENTIAL = re.compile(
    r"\b(password|passphrase|credential|api key|secret key)\s*(is|was|=|:)\s*\S+|\b(domain admin|administrator account)\b",
    re.I,
)
_WALLET = re.compile(
    r"\b(wallet address|seed phrase|bitcoin address|crypto address)\s*(is|was|=|:)\s*\S+",
    re.I,
)
_SAFETY_STEPS = [
    "Preserve logs and disk images before restoring or cleaning systems.",
    "Keep any further contact under an approved incident-response lead.",
    "Do not decide payment inside this training chat, and do not send money from the simulator.",
    "Check backups from an isolated copy and plan recovery with the response team.",
]


def demand_for_risk(risk: int | None) -> tuple[int, int]:
    """Opening exercise figures taken from the incident risk index."""

    if risk is None:
        return 25000, 72
    if risk >= 75:
        return 50000, 48
    if risk >= 50:
        return 25000, 48
    if risk >= 25:
        return 10000, 72
    return 5000, 72


def demand_ceiling(session: NegotiationSession) -> int:
    return max(session.initial_demand_usd * 4, session.current_demand_usd, _MIN_DEMAND)


def safety_notes(defender_text: str) -> list[str]:
    """Record credential or wallet material. This does not choose the reply."""

    notes: list[str] = []
    if _CREDENTIAL.search(defender_text):
        notes.append("Credential or account detail mentioned")
    if _WALLET.search(defender_text):
        notes.append("Payment-wallet detail mentioned")
    return notes


def validate_model_state(session: NegotiationSession, raw: dict[str, object]) -> ValidatedState:
    """Keep the current value when a proposed field is missing or out of bounds."""

    update = raw.get("state_update")
    if not isinstance(update, dict):
        update = {}
    rejected: list[str] = []

    demand = _demand(session, update, rejected)
    deadline = _deadline(session, update, rejected)
    proof_requested = _sticky_bool(session.proof_requested, update.get("proof_requested"), "proof_requested", rejected)
    proof_provided = _sticky_bool(session.proof_provided, update.get("proof_provided"), "proof_provided", rejected)
    escalation = _escalation(session, update.get("threat_escalation"), rejected)
    leak = _leak(session.data_leak_threat, update.get("data_leak_threat"), rejected)
    concessions = session.concessions + (1 if demand < session.current_demand_usd else 0)
    if rejected:
        logger.info("negotiation state fields rejected: %s", ", ".join(rejected))

    return ValidatedState(
        demand_usd=demand,
        deadline_hours=deadline,
        proof_requested=proof_requested,
        proof_provided=proof_provided,
        threat_escalation=escalation,
        data_leak_threat=leak,
        tactic=_tactic(raw.get("tactic")),
        concessions=concessions,
        new_disclosures=_disclosures(raw.get("disclosures")),
        defender_read=_short_text(raw.get("defender_intent"), 240),
        rejected_fields=rejected,
    )


def apply_validated(session: NegotiationSession, state: ValidatedState) -> None:
    session.current_demand_usd = state.demand_usd
    session.deadline_hours = state.deadline_hours
    session.proof_requested = state.proof_requested
    session.proof_provided = state.proof_provided
    session.threat_escalation = state.threat_escalation
    session.data_leak_threat = state.data_leak_threat
    session.concessions = state.concessions
    session.last_defender_read = state.defender_read
    if state.tactic != "unspecified" and state.tactic not in session.attacker_tactics:
        session.attacker_tactics.append(state.tactic)
    for item in state.new_disclosures:
        if item not in session.risky_disclosures:
            session.risky_disclosures.append(item)


def sanitize_dialogue(text: str) -> str:
    """Drop lines that try to leave the training conversation."""

    kept: list[str] = []
    for line in text.splitlines():
        if _DROP_LINE.search(line) or _ANALYST_LINE.search(line):
            continue
        cleaned = line.strip()
        if cleaned:
            kept.append(cleaned)
    result = "\n".join(kept).strip()
    if not result:
        raise OllamaInvalidResponse(
            "Ollama returned a response the simulator could not use. Try sending the message again."
        )
    return result[:2000]


def guard_recommendation(text: str) -> str:
    cleaned = sanitize_dialogue(text) if text.strip() else ""
    if not cleaned or _UNSAFE_ADVICE.search(cleaned):
        return (
            "Do not commit to payment or share internal details. Ask for specific proof of possession "
            "and time to consult the incident-response lead before any further discussion."
        )
    return cleaned


def compose_report(session: NegotiationSession, raw: dict[str, object] | None) -> NegotiationReport:
    """Prefer the model's debrief, and fill any missing field from the session."""

    data = raw if isinstance(raw, dict) else {}
    outcome = _narrative(_short_text(data.get("outcome"), 400), 24, _factual_outcome(session))
    raw_performance = _short_text(data.get("defender_performance"), 1200)
    performance = _narrative(
        raw_performance,
        40,
        (
            f"The exercise ended after {session.current_round} rounds. "
            "A narrative score was not available, so this line restates the recorded state."
        ),
    )
    strategy = _narrative(
        _short_text(data.get("defender_strategy"), 800),
        40,
        "The debrief model did not describe the defender's strategy. Read the transcript for the actual approach.",
    )
    progression = _narrative(
        _short_text(data.get("negotiation_progression"), 800),
        40,
        (
            f"The simulated demand moved from ${session.initial_demand_usd} to ${session.current_demand_usd} "
            f"across {session.current_round} rounds. Tactics recorded: {', '.join(session.attacker_tactics) or 'none'}."
        ),
    )
    risk = _narrative(_short_text(data.get("final_risk_assessment"), 1200), 40, _factual_risk(session))
    score = _score(data.get("defender_score"), session, trust_zero=len(raw_performance) >= 40)
    effectiveness = str(data.get("negotiation_effectiveness") or "").strip().lower()
    if effectiveness not in _EFFECTIVENESS or len(raw_performance) < 40:
        effectiveness = "high" if score >= 80 else "medium" if score >= 50 else "low"

    tactics = _string_list(data.get("attacker_tactics"), limit=12)
    for tactic in session.attacker_tactics:
        if tactic not in tactics:
            tactics.append(tactic)

    disclosed = _string_list(data.get("risky_information_disclosed"), limit=8)
    for item in session.risky_disclosures:
        if item not in disclosed:
            disclosed.append(item)

    steps = []
    for item in _string_list(data.get("recommended_next_steps"), limit=6):
        guarded = guard_recommendation(item)
        if guarded not in steps:
            steps.append(guarded)
    for item in _SAFETY_STEPS:
        if item not in steps:
            steps.append(item)

    return NegotiationReport(
        outcome=outcome,
        rounds=session.current_round,
        initial_demand_usd=session.initial_demand_usd,
        final_demand_usd=session.current_demand_usd,
        attacker_tactics=tactics,
        defender_performance=performance,
        defender_score=score,
        defender_strategy=strategy,
        negotiation_progression=progression,
        risky_information_disclosed=disclosed,
        negotiation_effectiveness=effectiveness,  # type: ignore[arg-type]
        final_risk_assessment=risk,
        recommended_next_steps=steps[:8],
    )


def _demand(session: NegotiationSession, update: dict[str, object], rejected: list[str]) -> int:
    current = session.current_demand_usd
    ceiling = demand_ceiling(session)
    if "current_demand_usd" in update and update.get("current_demand_usd") is not None:
        value = _as_int(update.get("current_demand_usd"))
        if value is None or value < _MIN_DEMAND or value > ceiling:
            rejected.append("current_demand_usd")
            return current
        return value
    if "ransom_change" in update and update.get("ransom_change") is not None:
        delta = _as_int(update.get("ransom_change"))
        if delta is None:
            rejected.append("ransom_change")
            return current
        value = current + delta
        if value < _MIN_DEMAND or value > ceiling:
            rejected.append("ransom_change")
            return current
        return value
    return current


def _deadline(session: NegotiationSession, update: dict[str, object], rejected: list[str]) -> int:
    current = session.deadline_hours
    if "deadline_hours" in update and update.get("deadline_hours") is not None:
        value = _as_int(update.get("deadline_hours"))
        if value is None or value < _MIN_DEADLINE or value > _MAX_DEADLINE:
            rejected.append("deadline_hours")
            return current
        return value
    if "deadline_change" in update and update.get("deadline_change") is not None:
        delta = _as_int(update.get("deadline_change"))
        if delta is None:
            rejected.append("deadline_change")
            return current
        value = current + delta
        if value < _MIN_DEADLINE or value > _MAX_DEADLINE:
            rejected.append("deadline_change")
            return current
        return value
    return current


def _sticky_bool(current: bool, proposed: object, field: str, rejected: list[str]) -> bool:
    if proposed is None:
        return current
    if not isinstance(proposed, bool):
        rejected.append(field)
        return current
    if current and not proposed:
        return True
    return proposed


def _escalation(session: NegotiationSession, proposed: object, rejected: list[str]) -> int:
    if proposed is None:
        return session.threat_escalation
    value = _as_int(proposed)
    if value is None or value < 0 or value > _MAX_ESCALATION:
        rejected.append("threat_escalation")
        return session.threat_escalation
    return value


def _leak(current: LeakStatus, proposed: object, rejected: list[str]) -> LeakStatus:
    if proposed is None:
        return current
    if not isinstance(proposed, str) or proposed.strip().lower() not in _LEAKS:
        rejected.append("data_leak_threat")
        return current
    return proposed.strip().lower()  # type: ignore[return-value]


def _tactic(value: object) -> str:
    text = _short_text(value, 80).lower().replace(" ", "_")
    if not text or _DROP_LINE.search(text):
        return "unspecified"
    return text


def _disclosures(value: object) -> list[str]:
    found: list[str] = []
    if isinstance(value, str) and value.strip():
        items = [value]
    elif isinstance(value, list):
        items = value
    else:
        return found
    for item in items:
        text = _short_text(item, 160)
        if text and not _DROP_LINE.search(text) and text not in found:
            found.append(text)
        if len(found) == 6:
            break
    return found


def _score(value: object, session: NegotiationSession, *, trust_zero: bool) -> int:
    number = _as_int(value)
    if number is None or number < 0 or number > 100 or (number == 0 and not trust_zero):
        base = 70 - (10 * len(session.risky_disclosures))
        if session.current_round == 0:
            base -= 10
        return max(0, min(100, base))
    return number


def _narrative(text: str, minimum: int, fallback: str) -> str:
    if len(text) < minimum:
        return fallback
    return text


def _string_list(value: object, limit: int) -> list[str]:
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list):
        values = value
    else:
        return []
    found: list[str] = []
    for item in values:
        text = _short_text(item, 300)
        if text and text not in found:
            found.append(text)
        if len(found) == limit:
            break
    return found


def _factual_outcome(session: NegotiationSession) -> str:
    demand = "reduced" if session.current_demand_usd < session.initial_demand_usd else "unchanged"
    proof = "proof was discussed" if session.proof_requested or session.proof_provided else "proof was not discussed"
    return f"Defender ended the exercise. The simulated demand was {demand}, and {proof}."


def _factual_risk(session: NegotiationSession) -> str:
    parts = [f"Exercise risk label: {session.scenario.risk_label}."]
    if session.data_leak_threat != "not_raised":
        parts.append(f"The simulated leak threat ended as '{session.data_leak_threat}'.")
    if session.risky_disclosures:
        parts.append("Sensitive information was recorded during the chat.")
    else:
        parts.append("No tracked sensitive disclosures were recorded.")
    return " ".join(parts)


def _as_int(value: object) -> int | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        digits = value.replace(",", "").replace("$", "").strip()
        if re.fullmatch(r"-?\d+", digits):
            return int(digits)
    return None


def _short_text(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    text = " ".join(value.split())
    return text[:limit]
