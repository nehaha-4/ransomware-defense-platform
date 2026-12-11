"""Errors raised by the negotiation simulator."""


class NegotiationError(Exception):
    """Base error with an API status and a stable code."""

    status_code = 400
    code = "negotiation_error"


class ScenarioNotFound(NegotiationError):
    status_code = 404
    code = "scenario_not_found"


class InvalidIdentifier(NegotiationError):
    status_code = 422
    code = "invalid_identifier"


class SessionNotFound(NegotiationError):
    status_code = 404
    code = "session_not_found"


class SessionClosed(NegotiationError):
    status_code = 409
    code = "session_closed"


class SessionBusy(NegotiationError):
    status_code = 409
    code = "turn_in_progress"


class OllamaError(NegotiationError):
    status_code = 503
    code = "ollama_error"


class OllamaUnavailable(OllamaError):
    code = "ollama_unavailable"


class OllamaModelMissing(OllamaError):
    code = "model_not_installed"


class OllamaTimeout(OllamaError):
    code = "ollama_timeout"


class OllamaInvalidResponse(OllamaError):
    status_code = 502
    code = "invalid_response"
