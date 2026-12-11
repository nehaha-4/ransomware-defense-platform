"""Index newest-first risk event reads.

Revision ID: 004_risk_event_created_at_index
Revises: 003_telemetry_history
"""

from typing import Sequence, Union

from alembic import op

revision: str = "004_risk_event_created_at_index"
down_revision: Union[str, None] = "003_telemetry_history"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.create_index(
                "ix_risk_events_created_at",
                "risk_events",
                ["created_at"],
                postgresql_concurrently=True,
            )
        return
    op.create_index("ix_risk_events_created_at", "risk_events", ["created_at"])


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        with op.get_context().autocommit_block():
            op.drop_index(
                "ix_risk_events_created_at",
                table_name="risk_events",
                postgresql_concurrently=True,
            )
        return
    op.drop_index("ix_risk_events_created_at", table_name="risk_events")
