"""Evidence attached to a response. Values come from the score or correlated events."""

from __future__ import annotations

from collections.abc import Sequence

from pydantic import BaseModel, Field

from rdp_common.schemas.events import EventEnvelope
from rdp_common.schemas.risk import RiskScore


class FileObservation(BaseModel):
    path: str
    entropy: float | None = None
    operation: str | None = None
    extension: str | None = None
    event_id: str | None = None


class EndpointObservation(BaseModel):
    remote_ip: str
    remote_port: int | None = None
    protocol: str | None = None
    direction: str | None = None
    event_id: str | None = None
    local_addr: str | None = None


class ResponseEvidence(BaseModel):
    files: list[FileObservation] = Field(default_factory=list)
    endpoints: list[EndpointObservation] = Field(default_factory=list)


def evidence_from_envelopes(score: RiskScore, envelopes: Sequence[EventEnvelope]) -> ResponseEvidence:
    """Use only source events for this score. Missing paths and IPs stay missing."""

    wanted = {str(item) for item in score.source_event_ids}
    files: list[FileObservation] = []
    endpoints: list[EndpointObservation] = []
    seen_paths: set[str] = set()
    seen_endpoints: set[tuple[str, int | None, str | None, str | None]] = set()
    for envelope in envelopes:
        if str(envelope.event_id) not in wanted or envelope.host_id != score.host_id:
            continue
        payload = envelope.payload
        kind = getattr(payload, "event_type", None)
        if kind == "file":
            path = str(payload.path)
            if path in seen_paths:
                continue
            seen_paths.add(path)
            extension = payload.extension
            files.append(
                FileObservation(
                    path=path,
                    entropy=payload.entropy,
                    operation=payload.operation.value if payload.operation else None,
                    extension=extension,
                    event_id=str(envelope.event_id),
                )
            )
        elif kind == "network" and payload.remote_addr is not None:
            remote = str(payload.remote_addr)
            key = (remote, payload.remote_port, payload.protocol, payload.direction.value if payload.direction else None)
            if key in seen_endpoints:
                continue
            seen_endpoints.add(key)
            endpoints.append(
                EndpointObservation(
                    remote_ip=remote,
                    remote_port=payload.remote_port,
                    protocol=payload.protocol,
                    direction=payload.direction.value if payload.direction else None,
                    event_id=str(envelope.event_id),
                    local_addr=str(payload.local_addr) if payload.local_addr is not None else None,
                )
            )
        elif kind == "packet" and payload.destination_ip is not None:
            remote = str(payload.destination_ip)
            key = (remote, payload.destination_port, payload.protocol, None)
            if key in seen_endpoints:
                continue
            seen_endpoints.add(key)
            endpoints.append(
                EndpointObservation(
                    remote_ip=remote,
                    remote_port=payload.destination_port,
                    protocol=payload.protocol,
                    direction=None,
                    event_id=str(envelope.event_id),
                    local_addr=str(payload.source_ip) if payload.source_ip is not None else None,
                )
            )
    return ResponseEvidence(files=files, endpoints=endpoints)
