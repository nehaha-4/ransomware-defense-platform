"""Redis Streams publisher and consumer for signed EventEnvelope messages."""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping
from typing import Any

import redis
from redis.exceptions import ResponseError

from rdp_common.crypto import sign_envelope, verify_envelope
from rdp_common.enums import EventKind
from rdp_common.schemas.events import EventEnvelope
from rdp_common.schemas.risk import RiskScore
from rdp_common.settings import AppConfig, StreamNames


class EnvelopeCodec:
    """Encode and decode EventEnvelope values as Redis Stream string fields."""

    FIELD_ENVELOPE = "envelope"
    FIELD_EVENT_ID = "event_id"
    FIELD_SCHEMA_VERSION = "schema_version"
    FIELD_KIND = "kind"

    def encode(self, envelope: EventEnvelope) -> dict[str, str]:
        return {
            self.FIELD_SCHEMA_VERSION: envelope.schema_version,
            self.FIELD_EVENT_ID: str(envelope.event_id),
            self.FIELD_KIND: envelope.kind.value,
            self.FIELD_ENVELOPE: envelope.model_dump_json(),
        }

    def decode(self, fields: Mapping[str, Any]) -> EventEnvelope:
        raw = fields.get(self.FIELD_ENVELOPE)
        if raw is None:
            raise ValueError("stream message missing envelope field")
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return EventEnvelope.model_validate_json(raw)


class RedisStreamBus:
    """Publish and consume EventEnvelope records on Redis Streams."""

    def __init__(
        self,
        client: redis.Redis,
        *,
        streams: StreamNames | None = None,
        hmac_secret: str,
        codec: EnvelopeCodec | None = None,
        consumer_group: str = "rdp-engine",
    ) -> None:
        self._client = client
        self._streams = streams or StreamNames()
        self._hmac_secret = hmac_secret
        self._codec = codec or EnvelopeCodec()
        self._consumer_group = consumer_group

    @classmethod
    def from_config(cls, config: AppConfig, client: redis.Redis | None = None) -> RedisStreamBus:
        redis_client = client or redis.Redis.from_url(config.redis_url, decode_responses=True)
        return cls(
            redis_client,
            streams=config.streams,
            hmac_secret=config.hmac_secret,
            consumer_group=config.consumer_group,
        )

    def stream_for(self, kind: EventKind) -> str:
        mapping = {
            EventKind.FILE: self._streams.file_events,
            EventKind.HOST: self._streams.host_events,
            EventKind.NETWORK: self._streams.net_events,
            EventKind.PACKET: self._streams.net_events,
        }
        return mapping[kind]

    def publish(self, envelope: EventEnvelope, *, maxlen: int | None = None) -> str:
        """Sign (if needed) and XADD the envelope. Returns the Redis stream ID."""

        if not self._hmac_secret:
            raise ValueError("HMAC secret is required to publish envelopes")
        signed = envelope if envelope.hmac else sign_envelope(envelope, self._hmac_secret)
        if not verify_envelope(signed, self._hmac_secret):
            raise ValueError("envelope HMAC is invalid")
        stream = self.stream_for(signed.kind)
        if maxlen is None:
            message_id = self._client.xadd(stream, self._codec.encode(signed))
        else:
            message_id = self._client.xadd(
                stream,
                self._codec.encode(signed),
                maxlen=maxlen,
                approximate=True,
            )
        return str(message_id)

    def publish_risk_score(self, score: RiskScore) -> str:
        """XADD a RiskScore JSON payload to the risk stream. Does not execute prevention."""

        if not self._hmac_secret:
            raise ValueError("HMAC secret is required to publish risk scores")
        payload = score.model_dump_json()
        digest = hmac.new(self._hmac_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        message_id = self._client.xadd(
            self._streams.risk_events,
            {
                "kind": "risk",
                "event_id": str(score.event_id),
                "schema_version": score.schema_version,
                "payload": payload,
                "hmac": digest,
            },
        )
        return str(message_id)

    def publish_response_decision(self, decision: object, *, stream: str | None = None) -> str:
        """XADD a ResponseDecision JSON payload. Does not execute host actions."""

        if not self._hmac_secret:
            raise ValueError("HMAC secret is required to publish response decisions")
        payload = decision.model_dump_json()
        digest = hmac.new(self._hmac_secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()
        dest = stream or self._streams.response_events
        message_id = self._client.xadd(
            dest,
            {
                "kind": "response",
                "event_id": str(decision.event_id),
                "schema_version": decision.schema_version,
                "payload": payload,
                "hmac": digest,
            },
        )
        return str(message_id)

    def ensure_group(self, kind: EventKind, *, group: str | None = None, start_id: str = "0") -> None:
        stream = self.stream_for(kind)
        group_name = group or self._consumer_group
        try:
            self._client.xgroup_create(stream, group_name, id=start_id, mkstream=True)
        except ResponseError as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    def consume(
        self,
        kind: EventKind,
        *,
        consumer: str,
        group: str | None = None,
        count: int = 10,
        block_ms: int = 1,
    ) -> list[tuple[str, EventEnvelope]]:
        """Read new messages for a consumer group. Does not ACK."""

        stream = self.stream_for(kind)
        group_name = group or self._consumer_group
        raw = self._client.xreadgroup(
            group_name,
            consumer,
            {stream: ">"},
            count=count,
            block=block_ms,
        )
        results: list[tuple[str, EventEnvelope]] = []
        if not raw:
            return results
        for _stream_name, messages in raw:
            for message_id, fields in messages:
                envelope = self._codec.decode(fields)
                if not verify_envelope(envelope, self._hmac_secret):
                    raise ValueError(f"invalid HMAC on stream id {message_id}")
                results.append((str(message_id), envelope))
        return results

    def ack(self, kind: EventKind, message_id: str, *, group: str | None = None) -> None:
        stream = self.stream_for(kind)
        self._client.xack(stream, group or self._consumer_group, message_id)
