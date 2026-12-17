"""Persist administrator-authorized local lab assessments.

Revision ID: 0014_local_lab_assessments
Revises: 0013_administrator_recovery
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0014_local_lab_assessments"
down_revision: str | None = "0013_administrator_recovery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "local_lab_targets",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("label", sa.String(length=128), nullable=False),
        sa.Column("registered_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("authorization_confirmed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "target_type = 'juice_shop'",
            name="ck_local_lab_targets_type",
        ),
        sa.ForeignKeyConstraint(
            ["registered_by_user_id"], ["users.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "uq_local_lab_targets_owner_type",
        "local_lab_targets",
        ["registered_by_user_id", "target_type"],
        unique=True,
    )
    op.create_table(
        "local_lab_assessments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(), nullable=False),
        sa.Column("authorization_confirmed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default="running",
            nullable=False,
        ),
        sa.Column("result", sa.JSON(), nullable=True),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('running', 'completed', 'failed')",
            name="ck_local_lab_assessments_status",
        ),
        sa.ForeignKeyConstraint(
            ["target_id"], ["local_lab_targets.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"], ["users.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_local_lab_assessments_requester_created",
        "local_lab_assessments",
        ["requested_by_user_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_local_lab_assessments_requester_created",
        table_name="local_lab_assessments",
    )
    op.drop_table("local_lab_assessments")
    op.drop_index(
        "uq_local_lab_targets_owner_type",
        table_name="local_lab_targets",
    )
    op.drop_table("local_lab_targets")
