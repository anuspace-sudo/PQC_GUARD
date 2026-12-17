"""Store finding descriptions separately from technical rationale.

Revision ID: 0006_finding_descriptions
Revises: 0005_assessment_db_constraints
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_finding_descriptions"
down_revision: str | None = "0005_assessment_db_constraints"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "assessment_findings",
        sa.Column("description", sa.String(length=2000), nullable=True),
    )
    op.execute(
        "UPDATE assessment_findings SET description = rationale "
        "WHERE description IS NULL"
    )
    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("assessment_findings") as batch_op:
            batch_op.alter_column(
                "description",
                existing_type=sa.String(length=2000),
                nullable=False,
            )
    elif op.get_bind().dialect.name == "postgresql":
        op.alter_column(
            "assessment_findings",
            "description",
            existing_type=sa.String(length=2000),
            nullable=False,
        )
    else:
        raise RuntimeError(
            f"Unsupported migration dialect: {op.get_bind().dialect.name}"
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        with op.batch_alter_table("assessment_findings") as batch_op:
            batch_op.drop_column("description")
    elif op.get_bind().dialect.name == "postgresql":
        op.drop_column("assessment_findings", "description")
    else:
        raise RuntimeError(
            f"Unsupported migration dialect: {op.get_bind().dialect.name}"
        )
