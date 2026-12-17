"""Add single-use administrator recovery state.

Revision ID: 0013_administrator_recovery
Revises: 0012_pqc_migration_packages
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0013_administrator_recovery"
down_revision: str | None = "0012_pqc_migration_packages"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "administrator_recovery_state",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("consumed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.CheckConstraint("id = 1", name="ck_administrator_recovery_singleton"),
    )
    op.bulk_insert(
        sa.table(
            "administrator_recovery_state",
            sa.column("id", sa.Integer()),
            sa.column("consumed", sa.Boolean()),
        ),
        [{"id": 1, "consumed": False}],
    )


def downgrade() -> None:
    op.drop_table("administrator_recovery_state")
