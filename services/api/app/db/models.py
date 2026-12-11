"""System-of-record tables. This slice defines schema only; no seed data."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import BigInteger, Boolean, DateTime, Float, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.types import JSON, TypeDecorator


class UTCDateTime(TypeDecorator):
    """Timezone-aware UTC datetimes on every backend.

    PostgreSQL keeps the offset itself; SQLite (standalone mode) stores naive
    values, so they are normalised to UTC on write and marked UTC on read.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is not None and value.tzinfo is not None and dialect.name == "sqlite":
            return value.astimezone(timezone.utc).replace(tzinfo=None)
        return value

    def process_result_value(self, value, dialect):
        if value is not None and value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

from rdp_common.enums import IncidentStatus
from rdp_common.time import utcnow
from services.api.app.db.base import Base


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    host_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    status: Mapped[str] = mapped_column(
        String(64), nullable=False, default=IncidentStatus.OPEN.value, index=True
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    risk_events: Mapped[list[RiskEvent]] = relationship(back_populates="incident")


class RiskEvent(Base):
    __tablename__ = "risk_events"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    host_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    process_guid: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    risk: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    contributing_signals: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    incident_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("incidents.id"), nullable=True, index=True
    )
    created_at: Mapped[datetime] = mapped_column(
        UTCDateTime(), nullable=False, default=utcnow, index=True
    )

    incident: Mapped[Incident | None] = relationship(back_populates="risk_events")


class ActionAudit(Base):
    __tablename__ = "action_audit"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    command_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, unique=True)
    host_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    dry_run: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    issued_by: Mapped[str] = mapped_column(String(256), nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)


class ThreatResponseCase(Base):
    """One automated response case per risk event. Client success flags are not stored."""

    __tablename__ = "threat_response_cases"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    risk_event_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, unique=True, index=True)
    host_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    classification: Mapped[str] = mapped_column(String(128), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)
    risk: Mapped[int] = mapped_column(Integer, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    status: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    popup_eligible: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    manual_review: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    summary: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)

    actions: Mapped[list[ThreatResponseAction]] = relationship(back_populates="case")


class ThreatResponseAction(Base):
    __tablename__ = "threat_response_actions"
    __table_args__ = (UniqueConstraint("case_id", "action_type", name="uq_threat_action_case_type"),)

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    case_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("threat_response_cases.id"), nullable=False, index=True
    )
    action_type: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    started_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    result_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    error_details: Mapped[str | None] = mapped_column(Text, nullable=True)
    verification_status: Mapped[str] = mapped_column(String(64), nullable=False, default="not_checked")
    explanation: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)

    case: Mapped[ThreatResponseCase] = relationship(back_populates="actions")


class FileEntropyEvent(Base):
    """One filesystem observation. Entropy is not a risk score."""

    __tablename__ = "file_entropy_events"
    __table_args__ = (UniqueConstraint("event_id", name="uq_file_entropy_event_id"),)

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    event_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    host_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    path: Mapped[str] = mapped_column(String(2048), nullable=False)
    previous_path: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    operation: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    extension: Mapped[str | None] = mapped_column(String(64), nullable=True)
    size_before: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    size_after: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    entropy_before: Mapped[float | None] = mapped_column(Float, nullable=True)
    entropy_after: Mapped[float | None] = mapped_column(Float, nullable=True)
    entropy_delta: Mapped[float | None] = mapped_column(Float, nullable=True)
    measurement_mode: Mapped[str] = mapped_column(String(32), nullable=False)
    bytes_measured: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sample_layout: Mapped[str | None] = mapped_column(String(64), nullable=True)
    measurement_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    content_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    sensor: Mapped[str] = mapped_column(String(64), nullable=False, default="watchdog")
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, index=True)


class NetworkObservation(Base):
    """One host socket observation. Byte counters stay null when the sensor cannot measure them."""

    __tablename__ = "network_observations"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    event_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False, unique=True)
    host_id: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    observed_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, index=True)
    protocol: Mapped[str] = mapped_column(String(16), nullable=False)
    local_addr: Mapped[str] = mapped_column(String(64), nullable=False)
    local_port: Mapped[int] = mapped_column(Integer, nullable=False)
    remote_addr: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    remote_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    status: Mapped[str | None] = mapped_column(String(32), nullable=True)
    pid: Mapped[int | None] = mapped_column(Integer, nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(256), nullable=True)
    bytes_sent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    bytes_recv: Mapped[int | None] = mapped_column(Integer, nullable=True)
    observation_key: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    sensor: Mapped[str] = mapped_column(String(64), nullable=False, default="psutil.net_connections")
    collection_note: Mapped[str] = mapped_column(Text, nullable=False, default="")


class MlModel(Base):
    """Registry row for a trained artifact. Training is not implemented in this slice."""

    __tablename__ = "ml_models"

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    checksum_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    metrics: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), nullable=False, default=utcnow)
