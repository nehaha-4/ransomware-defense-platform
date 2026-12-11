"""HMAC-SHA256 signing for event envelopes."""

from __future__ import annotations

import hashlib
import hmac
import json
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from rdp_common.schemas.events import EventEnvelope


def canonical_envelope_bytes(envelope: EventEnvelope) -> bytes:
    """Serialize an envelope without `hmac` using sorted JSON keys."""

    payload = envelope.model_dump(mode="json", exclude={"hmac"})
    # Live envelopes omit these keys. Including explicit nulls would invalidate
    # signatures created before the fields existed.
    for key in ("origin", "simulation_run_id"):
        if payload.get(key) is None:
            payload.pop(key, None)
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_hmac(envelope: EventEnvelope, secret: str) -> str:
    if not secret:
        raise ValueError("HMAC secret must be a non-empty string")
    digest = hmac.new(secret.encode("utf-8"), canonical_envelope_bytes(envelope), hashlib.sha256)
    return digest.hexdigest()


def sign_envelope(envelope: EventEnvelope, secret: str) -> EventEnvelope:
    """Return a copy of `envelope` with `hmac` set."""

    unsigned = envelope.model_copy(update={"hmac": None})
    return unsigned.model_copy(update={"hmac": compute_hmac(unsigned, secret)})


def verify_envelope(envelope: EventEnvelope, secret: str) -> bool:
    if envelope.hmac is None:
        return False
    expected = compute_hmac(envelope.model_copy(update={"hmac": None}), secret)
    return hmac.compare_digest(envelope.hmac, expected)
