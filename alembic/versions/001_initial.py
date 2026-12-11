"""Initial system-of-record tables.

Revision ID: 001_initial
Revises:
Create Date: 2026-08-23
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "001_initial"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("host_id", sa.String(length=256), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_incidents_host_id", "incidents", ["host_id"])
    op.create_index("ix_incidents_status", "incidents", ["status"])

    op.create_table(
        "risk_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("host_id", sa.String(length=256), nullable=False),
        sa.Column("process_guid", sa.String(length=128), nullable=True),
        sa.Column("risk", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("contributing_signals", sa.JSON(), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column("incident_id", sa.Uuid(as_uuid=True), sa.ForeignKey("incidents.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_risk_events_host_id", "risk_events", ["host_id"])
    op.create_index("ix_risk_events_process_guid", "risk_events", ["process_guid"])
    op.create_index("ix_risk_events_incident_id", "risk_events", ["incident_id"])

    op.create_table(
        "action_audit",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("command_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("host_id", sa.String(length=256), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.Column("detail", sa.Text(), nullable=True),
        sa.Column("issued_by", sa.String(length=256), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("command_id", name="uq_action_audit_command_id"),
    )
    op.create_index("ix_action_audit_host_id", "action_audit", ["host_id"])

    op.create_table(
        "ml_models",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("name", sa.String(length=128), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=False),
        sa.Column("artifact_path", sa.String(length=1024), nullable=False),
        sa.Column("checksum_sha256", sa.String(length=64), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=True),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ml_models_name", "ml_models", ["name"])


def downgrade() -> None:
    op.drop_index("ix_ml_models_name", table_name="ml_models")
    op.drop_table("ml_models")
    op.drop_index("ix_action_audit_host_id", table_name="action_audit")
    op.drop_table("action_audit")
    op.drop_index("ix_risk_events_incident_id", table_name="risk_events")
    op.drop_index("ix_risk_events_process_guid", table_name="risk_events")
    op.drop_index("ix_risk_events_host_id", table_name="risk_events")
    op.drop_table("risk_events")
    op.drop_index("ix_incidents_status", table_name="incidents")
    op.drop_index("ix_incidents_host_id", table_name="incidents")
    op.drop_table("incidents")
