"""File, host, network payloads and the signed EventEnvelope wrapper."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, IPvAnyAddress, field_validator, model_validator

from rdp_common.enums import SCHEMA_VERSION, EventKind, FileOperation, NetworkDirection
from rdp_common.time import utcnow


class FileEvent(BaseModel):
    event_type: Literal["file"] = "file"
    path: str = Field(min_length=1)
    operation: FileOperation
    bytes_written: int | None = Field(default=None, ge=0)
    size_bytes: int | None = Field(default=None, ge=0)
    entropy: float | None = Field(default=None, ge=0.0, le=8.0)
    previous_path: str | None = None
    extension: str | None = None
    pid: int | None = Field(default=None, ge=0)
    process_guid: str | None = None


class HostEvent(BaseModel):
    event_type: Literal["host"] = "host"
    pid: int = Field(ge=0)
    process_guid: str | None = Field(default=None, min_length=1)
    name: str | None = Field(default=None, min_length=1)
    image_path: str | None = Field(default=None, min_length=1)
    parent_pid: int | None = Field(default=None, ge=0)
    parent_guid: str | None = None
    cpu_percent: float | None = Field(default=None, ge=0.0)
    memory_bytes: int | None = Field(default=None, ge=0)
    file_handles: int | None = Field(default=None, ge=0)
    create_time: datetime | None = None

    @field_validator("create_time")
    @classmethod
    def _aware_create_time(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("create_time must be timezone-aware")
        return value


class NetworkEvent(BaseModel):
    event_type: Literal["network"] = "network"
    protocol: Literal["tcp", "udp"]
    direction: NetworkDirection | None = None
    local_addr: IPvAnyAddress
    local_port: int = Field(ge=0, le=65535)
    remote_addr: IPvAnyAddress | None = None
    remote_port: int | None = Field(default=None, ge=0, le=65535)
    status: str | None = Field(default=None, min_length=1)
    pid: int | None = Field(default=None, ge=0)
    process_guid: str | None = None
    bytes_sent: int | None = Field(default=None, ge=0)
    bytes_recv: int | None = Field(default=None, ge=0)


class PacketEvent(BaseModel):
    """Header-only packet metadata; packet payload bytes are never part of the event."""

    event_type: Literal["packet"] = "packet"
    interface: str = Field(min_length=1, max_length=255)
    source_ip: IPvAnyAddress | None = None
    destination_ip: IPvAnyAddress | None = None
    source_port: int | None = Field(default=None, ge=0, le=65535)
    destination_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str = Field(min_length=1, max_length=32)
    packet_length: int = Field(ge=0, le=2**32 - 1)
    tcp_flags: str | None = Field(default=None, max_length=64)
    network_protocol: str | None = Field(default=None, max_length=32)
    transport_protocol: str | None = Field(default=None, max_length=32)
    packet_summary: str | None = Field(default=None, max_length=512)
    dns_query: str | None = Field(default=None, max_length=253)
    dns_query_type: str | None = Field(default=None, max_length=16)
    tls_record_version: str | None = Field(default=None, max_length=16)
    pid: int | None = Field(default=None, ge=0)
    process_name: str | None = Field(default=None, max_length=255)
    process_attribution: str = Field(default="unknown", max_length=16)


Payload = Annotated[FileEvent | HostEvent | NetworkEvent | PacketEvent, Field(discriminator="event_type")]


class EventEnvelope(BaseModel):
    schema_version: str = SCHEMA_VERSION
    event_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=utcnow)
    host_id: str = Field(min_length=1)
    process_guid: str | None = None
    kind: EventKind
    payload: Payload
    # Absent on live host telemetry. Simulation collectors set both so a consumer
    # can separate a test run from ordinary observations.
    origin: str | None = None
    simulation_run_id: str | None = None
    hmac: str | None = None

    @field_validator("timestamp")
    @classmethod
    def _require_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return value

    @field_validator("schema_version")
    @classmethod
    def _known_version(cls, value: str) -> str:
        if value != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version {value!r}; expected {SCHEMA_VERSION}")
        return value

    @model_validator(mode="after")
    def _kind_matches_payload(self) -> EventEnvelope:
        expected_kind = self.payload.event_type
        if self.kind.value != expected_kind:
            raise ValueError(
                f"kind {self.kind!r} does not match payload event_type {self.payload.event_type!r}"
            )
        payload_guid = getattr(self.payload, "process_guid", None)
        if self.process_guid is None and payload_guid:
            self.process_guid = payload_guid
        return self
