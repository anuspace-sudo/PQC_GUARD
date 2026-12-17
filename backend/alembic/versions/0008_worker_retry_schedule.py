"""Add durable assessment retry scheduling and lease fencing.

Revision ID: 0008_worker_retry_schedule
Revises: 0007_finding_integrity
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008_worker_retry_schedule"
down_revision: str | None = "0007_finding_integrity"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "assessment_runs",
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "assessment_runs",
        sa.Column("lease_token", sa.Uuid(as_uuid=True), nullable=True),
    )
    op.execute(
        sa.text(
            "UPDATE assessment_runs "
            "SET next_attempt_at = created_at "
            "WHERE next_attempt_at IS NULL"
        )
    )

    with op.batch_alter_table("assessment_runs") as batch_op:
        batch_op.alter_column(
            "next_attempt_at",
            existing_type=sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        )
        batch_op.create_unique_constraint(
            "uq_assessment_runs_lease_token",
            ["lease_token"],
        )
        batch_op.create_index(
            "ix_assessment_runs_queue_due",
            ["status", "next_attempt_at", "created_at"],
        )
        batch_op.create_index(
            "ix_assessment_runs_lease_expiry",
            ["status", "lease_expires_at"],
        )


def downgrade() -> None:
    with op.batch_alter_table("assessment_runs") as batch_op:
        batch_op.drop_index("ix_assessment_runs_lease_expiry")
        batch_op.drop_index("ix_assessment_runs_queue_due")
        batch_op.drop_constraint(
            "uq_assessment_runs_lease_token",
            type_="unique",
        )
        batch_op.drop_column("lease_token")
        batch_op.drop_column("next_attempt_at")
