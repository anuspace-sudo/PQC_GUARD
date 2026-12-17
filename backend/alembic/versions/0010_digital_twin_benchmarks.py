"""Add isolated Digital Twin benchmark executions and measurements.

Revision ID: 0010_digital_twin_benchmarks
Revises: 0009_digital_twin_foundation
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0010_digital_twin_benchmarks"
down_revision: str | None = "0009_digital_twin_foundation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "digital_twin_benchmark_executions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("profile_id", sa.String(length=64), nullable=False),
        sa.Column("profile_version", sa.String(length=32), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default="queued",
        ),
        sa.Column(
            "execution_authorized_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("environment", sa.JSON(), nullable=True),
        sa.Column("runner_image_digest", sa.String(length=128), nullable=True),
        sa.Column("worker_id", sa.String(length=128), nullable=True),
        sa.Column("lease_token", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "attempt_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'cancelling', 'completed', "
            "'failed', 'cancelled')",
            name="ck_digital_twin_benchmark_executions_status",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0 AND attempt_count <= 3",
            name="ck_digital_twin_benchmark_executions_attempt_count",
        ),
        sa.ForeignKeyConstraint(
            ["twin_id"], ["digital_twins.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "id", "twin_id", name="uq_digital_twin_execution_id_twin"
        ),
        sa.UniqueConstraint(
            "lease_token", name="uq_digital_twin_execution_lease_token"
        ),
    )
    op.create_index(
        "ix_digital_twin_benchmark_executions_queue",
        "digital_twin_benchmark_executions",
        ["status", "created_at"],
    )
    op.create_index(
        "ix_digital_twin_benchmark_executions_lease",
        "digital_twin_benchmark_executions",
        ["status", "lease_expires_at"],
    )

    op.create_table(
        "digital_twin_benchmark_measurements",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("execution_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("component_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("operation_key", sa.String(length=64), nullable=False),
        sa.Column("algorithm", sa.String(length=64), nullable=False),
        sa.Column("parameters", sa.JSON(), nullable=False),
        sa.Column("metrics", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["execution_id", "twin_id"],
            [
                "digital_twin_benchmark_executions.id",
                "digital_twin_benchmark_executions.twin_id",
            ],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["twin_id", "component_id"],
            ["digital_twin_components.twin_id", "digital_twin_components.id"],
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_digital_twin_benchmark_measurements_execution",
        "digital_twin_benchmark_measurements",
        ["execution_id"],
    )
    op.create_index(
        "ix_digital_twin_benchmark_measurements_component",
        "digital_twin_benchmark_measurements",
        ["twin_id", "component_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_digital_twin_benchmark_measurements_component",
        table_name="digital_twin_benchmark_measurements",
    )
    op.drop_index(
        "ix_digital_twin_benchmark_measurements_execution",
        table_name="digital_twin_benchmark_measurements",
    )
    op.drop_table("digital_twin_benchmark_measurements")
    op.drop_index(
        "ix_digital_twin_benchmark_executions_lease",
        table_name="digital_twin_benchmark_executions",
    )
    op.drop_index(
        "ix_digital_twin_benchmark_executions_queue",
        table_name="digital_twin_benchmark_executions",
    )
    op.drop_table("digital_twin_benchmark_executions")
