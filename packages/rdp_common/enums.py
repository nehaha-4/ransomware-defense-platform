"""Enumerations shared by envelopes, persistence, and the API."""

from enum import StrEnum

SCHEMA_VERSION = "1.0.0"


class EventKind(StrEnum):
    FILE = "file"
    HOST = "host"
    NETWORK = "network"
    PACKET = "packet"


class FileOperation(StrEnum):
    CREATE = "create"
    WRITE = "write"
    RENAME = "rename"
    DELETE = "delete"


class NetworkDirection(StrEnum):
    INBOUND = "inbound"
    OUTBOUND = "outbound"


class IncidentStatus(StrEnum):
    OPEN = "open"
    CONTAINED = "contained"
    FALSE_POSITIVE = "false_positive"


class ActionName(StrEnum):
    """Named prevention actions. This slice records commands only; it does not execute them."""

    LOG_ONLY = "log_only"
    SUSPEND_PROCESS = "suspend_process"
    BLOCK_EGRESS = "block_egress"
    QUARANTINE_COPY = "quarantine_copy"
    FREEZE_WRITES = "freeze_writes"
