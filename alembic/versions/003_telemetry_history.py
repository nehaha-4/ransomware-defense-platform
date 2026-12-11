"""File entropy history and host socket observations.

Revision ID: 003_telemetry_history
Revises: 002_threat_response
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "003_telemetry_history"
down_revision: Union[str, None] = "002_threat_response"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "file_entropy_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("event_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("host_id", sa.String(length=256), nullable=False),
        sa.Column("path", sa.String(length=2048), nullable=False),
        sa.Column("previous_path", sa.String(length=2048), nullable=True),
        sa.Column("operation", sa.String(length=32), nullable=False),
        sa.Column("extension", sa.String(length=64), nullable=True),
        sa.Column("size_before", sa.BigInteger(), nullable=True),
        sa.Column("size_after", sa.BigInteger(), nullable=True),
        sa.Column("entropy_before", sa.Float(), nullable=True),
        sa.Column("entropy_after", sa.Float(), nullable=True),
        sa.Column("entropy_delta", sa.Float(), nullable=True),
        sa.Column("measurement_mode", sa.String(length=32), nullable=False),
        sa.Column("bytes_measured", sa.Integer(), nullable=False),
        sa.Column("sample_layout", sa.String(length=64), nullable=True),
        sa.Column("measurement_error", sa.Text(), nullable=True),
        sa.Column("content_sha256", sa.String(length=64), nullable=True),
        sa.Column("sensor", sa.String(length=64), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("event_id", name="uq_file_entropy_event_id"),
    )
    op.create_index("ix_file_entropy_events_host_id", "file_entropy_events", ["host_id"])
    op.create_index("ix_file_entropy_events_operation", "file_entropy_events", ["operation"])
    op.create_index("ix_file_entropy_events_observed_at", "file_entropy_events", ["observed_at"])

    op.create_table(
        "network_observations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("event_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("host_id", sa.String(length=256), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("protocol", sa.String(length=16), nullable=False),
        sa.Column("local_addr", sa.String(length=64), nullable=False),
        sa.Column("local_port", sa.Integer(), nullable=False),
        sa.Column("remote_addr", sa.String(length=64), nullable=True),
        sa.Column("remote_port", sa.Integer(), nullable=True),
        sa.Column("status", sa.String(length=32), nullable=True),
        sa.Column("pid", sa.Integer(), nullable=True),
        sa.Column("process_name", sa.String(length=256), nullable=True),
        sa.Column("bytes_sent", sa.Integer(), nullable=True),
        sa.Column("bytes_recv", sa.Integer(), nullable=True),
        sa.Column("observation_key", sa.String(length=512), nullable=False),
        sa.Column("sensor", sa.String(length=64), nullable=False),
        sa.Column("collection_note", sa.Text(), nullable=False),
        sa.UniqueConstraint("event_id", name="uq_network_observation_event_id"),
    )
    op.create_index("ix_network_observations_host_id", "network_observations", ["host_id"])
    op.create_index("ix_network_observations_observed_at", "network_observations", ["observed_at"])
    op.create_index("ix_network_observations_remote_addr", "network_observations", ["remote_addr"])
    op.create_index("ix_network_observations_observation_key", "network_observations", ["observation_key"])


def downgrade() -> None:
    op.drop_index("ix_network_observations_observation_key", table_name="network_observations")
    op.drop_index("ix_network_observations_remote_addr", table_name="network_observations")
    op.drop_index("ix_network_observations_observed_at", table_name="network_observations")
    op.drop_index("ix_network_observations_host_id", table_name="network_observations")
    op.drop_table("network_observations")
    op.drop_index("ix_file_entropy_events_observed_at", table_name="file_entropy_events")
    op.drop_index("ix_file_entropy_events_operation", table_name="file_entropy_events")
    op.drop_index("ix_file_entropy_events_host_id", table_name="file_entropy_events")
    op.drop_table("file_entropy_events")
