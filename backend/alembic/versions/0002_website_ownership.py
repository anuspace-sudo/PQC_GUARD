"""Add website ownership verification tables.

Revision ID: 0002_website_ownership
Revises: 0001_iam_foundation
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002_website_ownership"
down_revision: str | None = "0001_iam_foundation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "websites",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("owner_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("domain", sa.String(length=253), nullable=False),
        sa.Column("scheme", sa.String(length=5), nullable=False),
        sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "scheme IN ('http', 'https')", name="ck_websites_scheme"
        ),
        sa.ForeignKeyConstraint(
            ["owner_user_id"], ["users.id"], ondelete="CASCADE"
        ),
        sa.UniqueConstraint("domain", name="uq_websites_domain"),
    )
    op.create_index("ix_websites_owner_user_id", "websites", ["owner_user_id"])

    op.create_table(
        "website_verification_challenges",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("website_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_scheme", sa.String(length=5), nullable=False),
        sa.Column("purpose", sa.String(length=16), nullable=False),
        sa.Column("token_digest", sa.String(length=64), nullable=False),
        sa.Column("token_ciphertext", sa.Text(), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("is_current", sa.Boolean(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('pending', 'verified', 'expired', 'failed')",
            name="ck_website_verification_challenges_status",
        ),
        sa.CheckConstraint(
            "attempts >= 0 AND attempts <= 5",
            name="ck_website_verification_challenges_attempts",
        ),
        sa.CheckConstraint(
            "requested_scheme IN ('http', 'https')",
            name="ck_website_verification_challenges_scheme",
        ),
        sa.CheckConstraint(
            "purpose IN ('initial', 'reverification', 'transfer')",
            name="ck_website_verification_challenges_purpose",
        ),
        sa.ForeignKeyConstraint(
            ["website_id"], ["websites.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"], ["users.id"], ondelete="CASCADE"
        ),
    )
    op.create_index(
        "uq_website_verification_challenges_current",
        "website_verification_challenges",
        ["website_id"],
        unique=True,
        postgresql_where=sa.text("is_current = true"),
        sqlite_where=sa.text("is_current = 1"),
    )
    op.create_index(
        "ix_website_verification_challenges_requester",
        "website_verification_challenges",
        ["requested_by_user_id", "website_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_website_verification_challenges_requester",
        table_name="website_verification_challenges",
    )
    op.drop_index(
        "uq_website_verification_challenges_current",
        table_name="website_verification_challenges",
    )
    op.drop_table("website_verification_challenges")
    op.drop_index("ix_websites_owner_user_id", table_name="websites")
    op.drop_table("websites")
