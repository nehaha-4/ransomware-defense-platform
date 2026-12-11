"""Structured negotiation state controlled by the backend."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


LeakStatus = Literal["not_raised", "threatened", "escalated"]
SessionStatus = Literal["active", "ended"]
ScenarioSource = Literal["demo", "incident", "risk_event", "library", "custom"]
Effectiveness = Literal["high", "medium", "low"]


class ScenarioSummary(BaseModel):
    source: ScenarioSource
    incident_id: str | None = None
    risk_event_id: str | None = None
    title: str
    host_id: str
    risk_level: int | None = None
    risk_label: str
    affected_files: list[str] = Field(default_factory=list)
    entropy_summary: str | None = None
    network_indicators: list[str] = Field(default_factory=list)
    suspected_exfiltration: bool | None = None
    detection_confidence: float | None = None
    contributing_signals: list[str] = Field(default_factory=list)
    notes: str = ""
    # Optional exercise context used by the scenario library and custom scenarios.
    organization: str | None = Field(default=None, max_length=120)
    sector: str | None = Field(default=None, max_length=80)
    attacker_group: str | None = Field(default=None, max_length=80)
    persona: str | None = Field(default=None, max_length=40)
    attack_vector: str | None = Field(default=None, max_length=160)
    briefing: str | None = Field(default=None, max_length=1500)


class NegotiationMessage(BaseModel):
    role: Literal["attacker", "defender"]
    content: str
    round: int
    created_at: str


class NegotiationReport(BaseModel):
    outcome: str
    rounds: int
    initial_demand_usd: int
    final_demand_usd: int
    attacker_tactics: list[str]
    defender_performance: str
    defender_score: int
    defender_strategy: str = ""
    negotiation_progression: str = ""
    risky_information_disclosed: list[str]
    negotiation_effectiveness: Effectiveness
    final_risk_assessment: str
    recommended_next_steps: list[str]


class NegotiationSession(BaseModel):
    session_id: str
    incident_id: str | None = None
    risk_event_id: str | None = None
    scenario: ScenarioSummary
    messages: list[NegotiationMessage] = Field(default_factory=list)
    current_round: int = 0
    initial_demand_usd: int
    current_demand_usd: int
    deadline_hours: int
    proof_requested: bool = False
    proof_provided: bool = False
    threat_escalation: int = 0
    data_leak_threat: LeakStatus = "not_raised"
    status: SessionStatus = "active"
    outcome: str | None = None
    attacker_tactics: list[str] = Field(default_factory=list)
    risky_disclosures: list[str] = Field(default_factory=list)
    concessions: int = 0
    last_defender_read: str = ""
    ollama_model: str
    report: NegotiationReport | None = None
    created_at: str
    updated_at: str


class ScenarioOption(BaseModel):
    kind: ScenarioSource
    id: str | None = None
    label: str
    scenario: ScenarioSummary


class ScenarioList(BaseModel):
    options: list[ScenarioOption]
    warning: str | None = None


class StatementAnalysis(BaseModel):
    attacker_tactic: str = Field(min_length=1)
    threat_type: str = Field(min_length=1)
    severity: Literal["low", "medium", "high", "critical"]
    negotiation_pressure: Literal["low", "medium", "high"]
    recommended_defensive_action: str = Field(min_length=1)
    avoid_revealing: list[str]
    recommended_response: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    ollama_model: str


class ValidatedState(BaseModel):
    """Model-proposed negotiation changes after backend bound checks.

    The language model chooses the conversational move. This object is only
    the portion of that proposal the API is willing to store.
    """

    demand_usd: int
    deadline_hours: int
    proof_requested: bool
    proof_provided: bool
    threat_escalation: int
    data_leak_threat: LeakStatus
    tactic: str
    concessions: int
    new_disclosures: list[str]
    defender_read: str
    rejected_fields: list[str] = Field(default_factory=list)
