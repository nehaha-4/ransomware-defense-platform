"""Automated threat-response cases and action outcomes.

Revision ID: 002_threat_response
Revises: 001_initial
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "002_threat_response"
down_revision: Union[str, None] = "001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "threat_response_cases",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("risk_event_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("host_id", sa.String(length=256), nullable=False),
        sa.Column("classification", sa.String(length=128), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("risk", sa.Integer(), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("status", sa.String(length=64), nullable=False),
        sa.Column("mode", sa.String(length=32), nullable=False),
        sa.Column("popup_eligible", sa.Boolean(), nullable=False),
        sa.Column("manual_review", sa.Boolean(), nullable=False),
        sa.Column("summary", sa.JSON(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("risk_event_id", name="uq_threat_response_risk_event"),
    )
    op.create_index("ix_threat_response_cases_host_id", "threat_response_cases", ["host_id"])
    op.create_index("ix_threat_response_cases_status", "threat_response_cases", ["status"])

    op.create_table(
        "threat_response_actions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("case_id", sa.Uuid(as_uuid=True), sa.ForeignKey("threat_response_cases.id"), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("mode", sa.String(length=32), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence_references", sa.JSON(), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("result_summary", sa.Text(), nullable=False),
        sa.Column("error_details", sa.Text(), nullable=True),
        sa.Column("verification_status", sa.String(length=64), nullable=False),
        sa.Column("explanation", sa.JSON(), nullable=False),
        sa.UniqueConstraint("case_id", "action_type", name="uq_threat_action_case_type"),
    )
    op.create_index("ix_threat_response_actions_case_id", "threat_response_actions", ["case_id"])


def downgrade() -> None:
    op.drop_index("ix_threat_response_actions_case_id", table_name="threat_response_actions")
    op.drop_table("threat_response_actions")
    op.drop_index("ix_threat_response_cases_status", table_name="threat_response_cases")
    op.drop_index("ix_threat_response_cases_host_id", table_name="threat_response_cases")
    op.drop_table("threat_response_cases")
