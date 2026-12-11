"""Local Ollama client. No external language-model API is called."""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx

from rdp_common.settings import NegotiationConfig
from services.api.app.negotiation.errors import (
    OllamaInvalidResponse,
    OllamaModelMissing,
    OllamaTimeout,
    OllamaUnavailable,
)

_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.I)
_MESSAGE_KEY = re.compile(r'"message"\s*:\s*"')
logger = logging.getLogger(__name__)
_CLIENTS: dict[str, httpx.Client] = {}
_READY_UNTIL = 0.0
_READY_MODEL = ""
_WARM_STARTED = False
_WARM_LOCK = threading.Lock()


class _InferenceGate:
    """One local model at a time. A waiting reply starts before a waiting analysis."""

    def __init__(self) -> None:
        self._condition = threading.Condition()
        self._active = False
        self._replies_waiting = 0

    @contextmanager
    def reply(self) -> Iterator[None]:
        with self._condition:
            self._replies_waiting += 1
            while self._active:
                self._condition.wait()
            self._replies_waiting -= 1
            self._active = True
        try:
            yield
        finally:
            with self._condition:
                self._active = False
                self._condition.notify_all()

    @contextmanager
    def analysis(self) -> Iterator[None]:
        with self._condition:
            while self._active or self._replies_waiting:
                self._condition.wait()
            self._active = True
        try:
            yield
        finally:
            with self._condition:
                self._active = False
                self._condition.notify_all()


_GATE = _InferenceGate()


class OllamaClient:
    def __init__(self, config: NegotiationConfig, transport: httpx.BaseTransport | None = None) -> None:
        self.base_url = config.ollama_base_url.rstrip("/")
        self.model = config.model.strip()
        self.timeout = float(config.timeout_seconds)
        self.temperature = float(config.temperature)
        self.num_ctx = int(config.num_ctx)
        self.num_predict = int(config.num_predict)
        self.analysis_num_predict = int(config.analysis_num_predict)
        self.keep_alive = config.keep_alive.strip() or "30m"
        self._transport = transport
        self._owned_client: httpx.Client | None = None

    def ensure_ready(self) -> str:
        """Confirm Ollama is reachable and the configured model is installed."""

        if not self.model:
            raise OllamaModelMissing("No Ollama model is configured. Set negotiation.model or RDP_OLLAMA_MODEL.")
        global _READY_MODEL, _READY_UNTIL
        if _READY_MODEL == self.model and time.monotonic() < _READY_UNTIL:
            return self.model
        try:
            response = self._client().get("/api/tags", timeout=15.0)
        except httpx.TimeoutException as exc:
            raise OllamaTimeout(_timeout_message(self.base_url)) from exc
        except httpx.HTTPError as exc:
            raise OllamaUnavailable(_unavailable_message(self.base_url)) from exc
        if response.status_code >= 400:
            raise OllamaUnavailable(_unavailable_message(self.base_url))
        try:
            payload = response.json()
        except ValueError as exc:
            raise OllamaInvalidResponse(
                "Ollama returned a response the simulator could not use. Check `ollama serve` and try again."
            ) from exc
        names = _model_names(payload)
        if not _model_installed(self.model, names):
            installed = ", ".join(names) if names else "none"
            raise OllamaModelMissing(
                f"Ollama is running, but model '{self.model}' is not installed "
                f"(installed: {installed}). Install it with `ollama pull {self.model}`."
            )
        _READY_MODEL = self.model
        _READY_UNTIL = time.monotonic() + 60.0
        return self.model

    def warm(self) -> None:
        """Load the model in the background. A test transport never calls the daemon."""

        global _WARM_STARTED
        if self._transport is not None:
            return
        with _WARM_LOCK:
            if _WARM_STARTED:
                return
            _WARM_STARTED = True
        threading.Thread(target=self._warm, name="ollama-warm", daemon=True).start()

    def complete_json(
        self,
        messages: list[dict[str, str]],
        *,
        format_schema: dict[str, object] | None = None,
        num_predict: int | None = None,
        purpose: str = "reply",
    ) -> dict[str, object]:
        payload = self._payload(messages, format_schema=format_schema, num_predict=num_predict, stream=False)
        gate = _GATE.analysis() if purpose == "analysis" else _GATE.reply()
        try:
            with gate:
                response = self._client().post("/api/chat", json=payload, timeout=self.timeout)
        except httpx.TimeoutException as exc:
            raise OllamaTimeout(_timeout_message(self.base_url)) from exc
        except httpx.HTTPError as exc:
            raise OllamaUnavailable(_unavailable_message(self.base_url)) from exc
        is_analysis = any("coach defenders" in message.get("content", "").lower()
                          for message in messages if message.get("role") == "system")
        if is_analysis:
            logger.info("Ollama analysis response HTTP status=%s", response.status_code)
            if _response_trace_enabled():
                logger.debug("Ollama analysis raw response: %s", response.text)
        if response.status_code == 404:
            raise OllamaModelMissing(
                f"Ollama is running, but model '{self.model}' is not installed. "
                f"Install it with `ollama pull {self.model}`."
            )
        if response.status_code >= 400:
            raise OllamaUnavailable(
                f"Ollama returned HTTP {response.status_code}. Check that `ollama serve` is healthy and try again."
            )
        try:
            body = response.json()
        except ValueError as exc:
            if is_analysis:
                logger.warning("Ollama analysis response was not valid transport JSON: %s", type(exc).__name__)
            raise OllamaInvalidResponse(
                "Ollama returned a response the simulator could not use. Try again."
            ) from exc
        message = body.get("message") if isinstance(body, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, str) or not content.strip():
            if is_analysis and _response_trace_enabled():
                logger.debug("Ollama analysis extracted message/content: %r", content)
            raise OllamaInvalidResponse("Ollama returned an empty response. Try again.")
        if is_analysis and _response_trace_enabled():
            logger.debug("Ollama analysis extracted message/content: %s", content)
        try:
            parsed = parse_json_object(content)
        except OllamaInvalidResponse as exc:
            if is_analysis:
                logger.warning("Ollama analysis content JSON parsing failed: %s", str(exc))
            raise
        if is_analysis and _response_trace_enabled():
            logger.debug("Ollama analysis parsed JSON object: %r", parsed)
        self._log_timings(purpose, body if isinstance(body, dict) else {})
        return parsed

    def stream_json(
        self,
        messages: list[dict[str, str]],
        *,
        num_predict: int | None = None,
        purpose: str = "reply",
    ) -> Iterator[str]:
        """Yield assistant content as Ollama produces it. The caller assembles the JSON."""

        payload = self._payload(messages, format_schema=None, num_predict=num_predict, stream=True)
        gate = _GATE.analysis() if purpose == "analysis" else _GATE.reply()
        try:
            with gate:
                with self._client().stream("POST", "/api/chat", json=payload, timeout=self.timeout) as response:
                    if response.status_code == 404:
                        raise OllamaModelMissing(
                            f"Ollama is running, but model '{self.model}' is not installed. "
                            f"Install it with `ollama pull {self.model}`."
                        )
                    if response.status_code >= 400:
                        raise OllamaUnavailable(
                            f"Ollama returned HTTP {response.status_code}. Check that `ollama serve` is healthy and try again."
                        )
                    final: dict[str, object] = {}
                    for line in response.iter_lines():
                        if not line:
                            continue
                        try:
                            body = json.loads(line)
                        except ValueError as exc:
                            raise OllamaInvalidResponse(
                                "Ollama returned a response the simulator could not use. Try again."
                            ) from exc
                        if not isinstance(body, dict):
                            continue
                        message = body.get("message")
                        content = message.get("content") if isinstance(message, dict) else None
                        if isinstance(content, str) and content:
                            yield content
                        if body.get("done"):
                            final = body
                    self._log_timings(purpose, final)
        except httpx.TimeoutException as exc:
            raise OllamaTimeout(_timeout_message(self.base_url)) from exc
        except httpx.HTTPError as exc:
            raise OllamaUnavailable(_unavailable_message(self.base_url)) from exc

    def _payload(
        self,
        messages: list[dict[str, str]],
        *,
        format_schema: dict[str, object] | None,
        num_predict: int | None,
        stream: bool,
    ) -> dict[str, object]:
        return {
            "model": self.model,
            "stream": stream,
            "format": format_schema or "json",
            "keep_alive": self.keep_alive,
            "messages": messages,
            "options": {
                "temperature": self.temperature,
                "num_predict": self.num_predict if num_predict is None else num_predict,
                "num_ctx": self.num_ctx,
            },
        }

    def _client(self) -> httpx.Client:
        if self._transport is not None:
            if self._owned_client is None:
                self._owned_client = httpx.Client(
                    base_url=self.base_url, timeout=self.timeout, transport=self._transport
                )
            return self._owned_client
        client = _CLIENTS.get(self.base_url)
        if client is None:
            client = httpx.Client(base_url=self.base_url, timeout=self.timeout)
            _CLIENTS[self.base_url] = client
        return client

    def _warm(self) -> None:
        try:
            self.complete_json(
                [{"role": "user", "content": 'Reply with JSON {"ok":true} and nothing else.'}],
                num_predict=24,
                purpose="warm",
            )
            logger.info("negotiation model is loaded model=%s keep_alive=%s", self.model, self.keep_alive)
        except Exception:
            logger.info("negotiation model warm-up did not finish", exc_info=True)

    def _log_timings(self, purpose: str, body: dict[str, object]) -> None:
        def seconds(key: str) -> float:
            value = body.get(key)
            return round(float(value) / 1_000_000_000, 3) if isinstance(value, (int, float)) else 0.0

        logger.info(
            "ollama %s load=%.3fs prompt_eval=%.3fs prompt_tokens=%s eval=%.3fs eval_tokens=%s",
            purpose,
            seconds("load_duration"),
            seconds("prompt_eval_duration"),
            body.get("prompt_eval_count"),
            seconds("eval_duration"),
            body.get("eval_count"),
        )


def message_so_far(content: str) -> str:
    """Return the dialogue text already present inside a partial JSON object."""

    match = _MESSAGE_KEY.search(content)
    if match is None:
        return ""
    characters: list[str] = []
    escaped = False
    for character in content[match.end():]:
        if escaped:
            characters.append({"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}.get(character, character))
            escaped = False
            continue
        if character == "\\":
            escaped = True
            continue
        if character == '"':
            break
        characters.append(character)
    return "".join(characters)


def parse_json_object(content: str) -> dict[str, object]:
    text = _FENCE.sub("", content.strip())
    try:
        data = json.loads(text)
    except json.JSONDecodeError as whole_error:
        decoder = json.JSONDecoder()
        data = None
        for start, character in enumerate(text):
            if character != "{":
                continue
            try:
                candidate, _end = decoder.raw_decode(text, start)
            except json.JSONDecodeError:
                continue
            if isinstance(candidate, dict):
                data = candidate
                break
        if data is None:
            logger.debug(
                "Ollama JSON parse details: %s at line %s column %s",
                whole_error.msg,
                whole_error.lineno,
                whole_error.colno,
            )
            raise OllamaInvalidResponse("Ollama returned invalid JSON. Try again.") from whole_error
    if not isinstance(data, dict):
        raise OllamaInvalidResponse("Ollama returned JSON that was not an object. Try again.")
    return data


def _response_trace_enabled() -> bool:
    """Raw model output is sensitive; only expose it with explicit local-dev opt-in."""

    environment = os.getenv("RDP_ENV", "").strip().lower()
    return (
        environment in {"development", "dev", "local", "test"}
        and os.getenv("RDP_OLLAMA_TRACE_RESPONSE", "").strip().lower() in {"1", "true", "yes"}
    )


def _model_names(payload: object) -> list[str]:
    if not isinstance(payload, dict):
        return []
    models = payload.get("models")
    if not isinstance(models, list):
        return []
    names: list[str] = []
    for item in models:
        if isinstance(item, dict):
            name = item.get("name") or item.get("model")
            if isinstance(name, str) and name.strip():
                names.append(name.strip())
    return names


def _model_installed(requested: str, installed: list[str]) -> bool:
    wanted = requested.strip().lower()
    for name in installed:
        current = name.lower()
        base = current.split(":", 1)[0]
        if wanted == current or wanted == base or current.startswith(wanted + ":"):
            return True
    return False


def _unavailable_message(base_url: str) -> str:
    return (
        f"Ollama is not running at {base_url}. Start it with `ollama serve` and try again."
    )


def _timeout_message(base_url: str) -> str:
    return (
        f"Ollama at {base_url} did not respond before the timeout. "
        "Check that the model is loaded and try again."
    )
