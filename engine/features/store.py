"""Short-term Redis cache for assembled FeatureVector values.

This is not an event bus. Keys are SET/GET/EXPIRE/DEL only; Redis Streams are
not used here.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import redis

from engine.features.assembler import FeatureVector
from engine.features.windows import WindowName, ensure_aware_utc

DEFAULT_TTL_SECONDS = 600
KEY_PREFIX = "rdp:features:"


def _token(value: str | int | None) -> str:
    if value is None:
        return "-"
    text = str(value)
    return text.replace(":", "_") if isinstance(value, str) else text


def feature_cache_key(
    *,
    host_id: str,
    process_guid: str | None,
    pid: int | None,
    window_name: WindowName | str,
    window_start: datetime,
    prefix: str = KEY_PREFIX,
) -> str:
    start = ensure_aware_utc(window_start).strftime("%Y%m%dT%H%M%SZ")
    name = window_name.value if isinstance(window_name, WindowName) else window_name
    return f"{prefix}{_token(host_id)}:{_token(process_guid)}:{_token(pid)}:{name}:{start}"


class FeatureStore:
    """Typed Redis feature cache. Does not publish or consume telemetry streams."""

    def __init__(
        self,
        client: redis.Redis,
        *,
        key_prefix: str = KEY_PREFIX,
        default_ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> None:
        if default_ttl_seconds < 0:
            raise ValueError("default_ttl_seconds must be >= 0")
        self._client = client
        self._prefix = key_prefix
        self._default_ttl = default_ttl_seconds

    def key_for(self, vector: FeatureVector) -> str:
        return feature_cache_key(
            host_id=vector.host_id,
            process_guid=vector.process_guid,
            pid=vector.pid,
            window_name=vector.window_name,
            window_start=vector.window_start,
            prefix=self._prefix,
        )

    def put(self, vector: FeatureVector, *, ttl_seconds: int | None = None) -> str:
        key = self.key_for(vector)
        ttl = self._default_ttl if ttl_seconds is None else ttl_seconds
        payload = vector.model_dump_json()
        if ttl > 0:
            self._client.set(key, payload, ex=ttl)
        else:
            self._client.set(key, payload)
        return key

    def get(self, key: str) -> FeatureVector | None:
        raw = self._client.get(key)
        if raw is None:
            return None
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
        return FeatureVector.model_validate_json(raw)

    def get_vector(
        self,
        *,
        host_id: str,
        process_guid: str | None,
        pid: int | None,
        window_name: WindowName | str,
        window_start: datetime,
    ) -> FeatureVector | None:
        key = feature_cache_key(
            host_id=host_id,
            process_guid=process_guid,
            pid=pid,
            window_name=window_name,
            window_start=window_start,
            prefix=self._prefix,
        )
        return self.get(key)

    def expire(self, key: str, ttl_seconds: int) -> bool:
        if ttl_seconds < 0:
            raise ValueError("ttl_seconds must be >= 0")
        result: Any = self._client.expire(key, ttl_seconds)
        return bool(result)

    def ttl(self, key: str) -> int:
        value = self._client.ttl(key)
        return int(value)

    def delete(self, key: str) -> bool:
        return bool(self._client.delete(key))
