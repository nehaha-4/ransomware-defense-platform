"""Prevention command contract. Commands are data only; this slice does not execute them."""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, Field, field_validator

from rdp_common.enums import SCHEMA_VERSION, ActionName
from rdp_common.time import utcnow


class ActionCommand(BaseModel):
    schema_version: str = SCHEMA_VERSION
    command_id: UUID = Field(default_factory=uuid4)
    timestamp: datetime = Field(default_factory=utcnow)
    host_id: str = Field(min_length=1)
    action: ActionName
    dry_run: bool = True
    target_process_guid: str | None = None
    reason: str = Field(min_length=1)
    issued_by: str = Field(min_length=1)

    @field_validator("schema_version")
    @classmethod
    def _known_version(cls, value: str) -> str:
        if value != SCHEMA_VERSION:
            raise ValueError(f"unsupported schema_version {value!r}")
        return value

    @field_validator("dry_run")
    @classmethod
    def _keep_dry_run(cls, value: bool) -> bool:
        # Foundation slice records commands as dry-run only.
        if value is False:
            raise ValueError("ActionCommand.dry_run must be true in this slice")
        return True
