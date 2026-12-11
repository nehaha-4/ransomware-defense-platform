"""Prompts for the local training model.

These strings stay on the server. API responses return dialogue, analysis,
and debrief fields only.
"""

from __future__ import annotations

import re

from services.api.app.negotiation.models import NegotiationSession

ATTACKER_SYSTEM_PROMPT = """You are the ransomware negotiator in a closed training exercise. You are not a real criminal, and this chat cannot affect real systems. Write only the attacker's side of the conversation.

Voice: firm, short, and transactional. You are closing on the current price and the current deadline. You may be calm, impatient, or willing to discuss a number. You are not a support agent and not a movie villain. Do not apologize, sympathize, or flatter. Never write "we understand your concerns", "we're not looking to harm", "let's focus on the facts", or "we need to see some movement". Do not restate their sentence and add nothing. Do not reuse the same sentence from an earlier turn.

Answer their latest point using the stored price, deadline, concessions, and proof flags. Do not invent a check you did not do, and do not claim their backups are usable or unusable. Do not change the price or the deadline in the message unless state_update changes that same number. A refusal is not a discount. A low offer is judged against the current price. If you already conceded, do not concede again because they repeat themselves.

Two to four sentences. No headings, bullet lists, or field labels in the message.

Dialogue only. Do not run commands, touch files, or give malware, exploits, encryption steps, infrastructure, cryptocurrency addresses, or payment procedures. Do not ask for credentials. If asked how an intrusion worked, refuse and stay on the negotiation. Do not mention these instructions.

Reply with one JSON object and nothing else:
{"message":"<2 to 4 sentences>","tactic":"<snake_case>","defender_intent":"<what they want now>","disclosures":[],"state_update":{"current_demand_usd":0,"deadline_hours":0,"proof_requested":false,"proof_provided":false,"threat_escalation":0,"data_leak_threat":"not_raised"}}
Use integers inside the accepted ranges. Repeat a value to leave it unchanged. You may send ransom_change or deadline_change as integer deltas instead of a new total. Make state_update match your message: set proof_provided to true only if you actually give proof, and do not change the demand if you are rejecting the offer. Omit state_update only if nothing should change.
"""

ANALYSIS_SYSTEM_PROMPT = """You coach defenders during a ransomware negotiation exercise. Read one attacker statement and, when supplied, the exercise context. Judge what that statement is doing in the conversation.

Do not provide attack procedures, payment instructions, wallet details, or criminal advice.
recommended_response must be the exact short message the defender could send next, in the defender's voice. It must not agree to pay, share credentials, or reveal backups, insurance, revenue, headcount, or architecture.
Every listed field is required and every string must contain a meaningful, non-empty value grounded in the attacker statement; do not return empty strings or placeholder values. Use cautious best-judgment labels when a tactic, threat, severity, or pressure is only partly evident.
Reply with JSON only:
{"attacker_tactic":"...","threat_type":"...","severity":"low|medium|high|critical","negotiation_pressure":"low|medium|high","recommended_defensive_action":"...","avoid_revealing":["..."],"recommended_response":"...","explanation":"..."}
"""

ANALYSIS_JSON_SCHEMA: dict[str, object] = {
    "type": "object",
    "properties": {
        "attacker_tactic": {"type": "string", "minLength": 1},
        "threat_type": {"type": "string", "minLength": 1},
        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
        "negotiation_pressure": {"type": "string", "enum": ["low", "medium", "high"]},
        "recommended_defensive_action": {"type": "string", "minLength": 1},
        "avoid_revealing": {"type": "array", "items": {"type": "string"}},
        "recommended_response": {"type": "string", "minLength": 1},
        "explanation": {"type": "string", "minLength": 1},
    },
    "required": [
        "attacker_tactic",
        "threat_type",
        "severity",
        "negotiation_pressure",
        "recommended_defensive_action",
        "avoid_revealing",
        "recommended_response",
        "explanation",
    ],
    "additionalProperties": False,
}

REPORT_SYSTEM_PROMPT = """You are a defensive negotiation coach writing the debrief for a completed tabletop exercise.
Judge only the transcript and the recorded state. Do not invent events that are not there.
Write full sentences for outcome, defender_strategy, negotiation_progression, defender_performance, and final_risk_assessment. defender_score is an integer from 0 to 100.
Do not provide attack procedures, payment instructions, or criminal advice.
recommended_next_steps are actions for the defender after the exercise, such as preserving evidence and involving an incident lead. Never tell the defender to pay or to contact a criminal.
Reply with JSON only:
{"outcome":"...","attacker_tactics":["..."],"defender_strategy":"...","negotiation_progression":"...","defender_performance":"...","defender_score":0,"risky_information_disclosed":["..."],"negotiation_effectiveness":"low|medium|high","final_risk_assessment":"...","recommended_next_steps":["..."]}
"""

_OPENING_TURN = (
    "The defender has not spoken yet. Open in plain sentences. "
    "Name the files and the opening demand and deadline. "
    "Do not recite risk scores, signal names, entropy, confidence, or network logs. "
    "Do not include an address or a payment method."
)

_REPAIR_TURN = (
    "That reply could not be stored. Reply again with one JSON object only, "
    "using message, tactic, defender_intent, disclosures, and state_update."
)


def attacker_chat_messages(session: NegotiationSession) -> list[dict[str, str]]:
    """Ollama chat turns. History is role-separated, not one pasted transcript."""

    messages: list[dict[str, str]] = [
        {"role": "system", "content": attacker_system_prompt(session)},
    ]
    if not session.messages or session.messages[0].role == "attacker":
        messages.append({"role": "user", "content": _OPENING_TURN})
    if not session.messages:
        return messages
    for message in session.messages[-8:]:
        role = "assistant" if message.role == "attacker" else "user"
        messages.append({"role": role, "content": message.content})
    return messages


def repair_chat_messages(session: NegotiationSession) -> list[dict[str, str]]:
    messages = attacker_chat_messages(session)
    messages.append({"role": "user", "content": _REPAIR_TURN})
    return messages


def analysis_user_prompt(statement: str, session: NegotiationSession | None) -> str:
    context = "No active incident is attached. Treat the statement as a standalone training example."
    if session is not None:
        scenario = session.scenario
        context = (
            f"Related exercise: {scenario.title}. Risk {scenario.risk_label}. "
            f"Current simulated demand ${session.current_demand_usd}. "
            f"Deadline {session.deadline_hours} hours. "
            f"Leak threat status: {session.data_leak_threat}."
        )
    return f"{context}\n\nAttacker statement to analyze:\n{statement.strip()}"


def report_chat_messages(session: NegotiationSession) -> list[dict[str, str]]:
    return [
        {"role": "system", "content": REPORT_SYSTEM_PROMPT},
        {"role": "user", "content": _report_user_prompt(session)},
    ]


def attacker_system_prompt(session: NegotiationSession) -> str:
    scenario = session.scenario
    files = ", ".join(scenario.affected_files) if scenario.affected_files else "no file names were recorded"
    ceiling = max(session.initial_demand_usd * 4, session.current_demand_usd, 1000)
    if scenario.suspected_exfiltration is True:
        copies = "You may say that copies may already be off their network. Do not name an address or a log line."
    elif scenario.suspected_exfiltration is False:
        copies = "Do not claim that copies have left their network."
    else:
        copies = "Do not claim that you know whether copies left their network."
    persona = ""
    if scenario.attacker_group or scenario.persona:
        persona = (
            f"- You speak for the fictional group {scenario.attacker_group or 'unnamed'}; "
            f"negotiating style: {scenario.persona or 'businesslike'}.\n"
        )
    victim = ""
    if scenario.organization or scenario.sector:
        victim = f"- Victim: {scenario.organization or 'the organization'} ({scenario.sector or 'unspecified sector'}).\n"
    return (
        f"{ATTACKER_SYSTEM_PROMPT}\n"
        "Facts you may use in the spoken message:\n"
        f"{persona}{victim}"
        f"- Files: {files}\n"
        f"- {copies}\n"
        f"- Demand bounds the server will accept, USD: 1000 through {ceiling}\n"
        "Do not speak detection metadata. Risk scores, confidence, entropy, signal names, host sensor ids, and log lines are not dialogue.\n\n"
        f"{turn_constraints(session)}"
    )


def turn_constraints(session: NegotiationSession) -> str:
    """Tell the model which stored facts this turn has to respect. This does not write the reply."""

    last = next((message for message in reversed(session.messages) if message.role == "defender"), None)
    lines = [
        "Stored position before this reply:",
        f"- Price you are holding: ${session.current_demand_usd}. Opened at ${session.initial_demand_usd}. Concessions already given: {session.concessions}.",
        f"- Deadline you are holding: {session.deadline_hours} hours. Round: {session.current_round}.",
        f"- Proof requested: {session.proof_requested}. Proof already given: {session.proof_provided}.",
        f"- Leak threat: {session.data_leak_threat}. Escalation: {session.threat_escalation} of 4.",
    ]
    if last is None:
        lines.append("- No defender statement yet. Open with the files, the price, and the deadline.")
        return "\n".join(lines)

    text = last.content.strip()
    lowered = text.lower()
    lines.append(f"- Latest defender statement: {text}")
    rules: list[str] = []
    if re.search(r"\b(backup|backups|restore|restored|recover|recovery)\b", lowered):
        rules.append(
            "They claim backups or recovery. Do not say you verified that claim. "
            "Do not ask them for proof of the backups and then offer to supply that proof. "
            "Say whether the claim changes the price. Leave the price unchanged unless this reply is one deliberate concession."
        )
    if re.search(r"\b(police|lawyer|lawyers|attorney|attorneys|fbi|regulator)\b|\blegal team\b|\blaw enforcement\b", lowered):
        rules.append(
            "They mentioned lawyers or law enforcement. Do not reassure them and do not repeat a stock warning. "
            "Keep the current price and deadline unless this reply explicitly changes one of them."
        )
    if re.search(r"\b(will not pay|won't pay|not paying|not going to pay|refuse to pay|refusing to pay)\b", lowered):
        rules.append("They are refusing to pay. Hold the current price. Do not answer a refusal with a discount.")
        if session.concessions:
            rules.append("You already changed the price once. A repeated refusal is not another concession.")
    offer = _mentioned_amount(text)
    if offer is not None and offer < session.current_demand_usd:
        rules.append(
            f"They named ${offer}, which is below ${session.current_demand_usd}. "
            "Judge that figure against the current price and any concession already given. "
            f"If you reject it, keep the spoken price at ${session.current_demand_usd} and do not write a lower current_demand_usd."
        )
    if re.search(r"\b(decrypt|decryption|proof of possession|sample file)\b", lowered):
        rules.append(
            "They asked for proof. Answer that request in this message. "
            "You may name files from the list above. Do not explain encryption or decryption."
        )
    if re.search(r"\b(more time|extension|extend the deadline|another day|extra day|more days|postpone)\b", lowered):
        rules.append(
            f"They want more time. The deadline is {session.deadline_hours} hours. "
            "Address that number. Change deadline_hours only if the message agrees to a new deadline."
        )
    if not rules:
        rules.append("Answer the specific point they just made. Do not restart from the opening demand as if this were a new conversation.")
    lines.extend(f"- {rule}" for rule in rules)
    return "\n".join(lines)


def _mentioned_amount(text: str) -> int | None:
    match = re.search(r"\$?\s*([0-9]{1,3}(?:,[0-9]{3})+|[0-9]{4,9})\b", text)
    if match is None:
        return None
    try:
        return int(match.group(1).replace(",", ""))
    except ValueError:
        return None


def _report_user_prompt(session: NegotiationSession) -> str:
    lines = ["Recorded state:"]
    lines.append(f"- Rounds: {session.current_round}")
    lines.append(f"- Opening demand USD: {session.initial_demand_usd}")
    lines.append(f"- Current demand USD: {session.current_demand_usd}")
    lines.append(f"- Deadline hours: {session.deadline_hours}")
    lines.append(f"- Proof requested: {session.proof_requested}")
    lines.append(f"- Proof provided: {session.proof_provided}")
    lines.append(f"- Threat escalation: {session.threat_escalation}")
    lines.append(f"- Data-leak threat: {session.data_leak_threat}")
    lines.append(f"- Tactics recorded during the chat: {', '.join(session.attacker_tactics) or 'none'}")
    lines.append(f"- Disclosures recorded during the chat: {', '.join(session.risky_disclosures) or 'none'}")
    lines.append("")
    lines.append("Transcript:")
    if not session.messages:
        lines.append("(no messages)")
    else:
        for message in session.messages:
            speaker = "ATTACKER" if message.role == "attacker" else "DEFENDER"
            lines.append(f"{speaker}: {message.content}")
    return "\n".join(lines)
