"""Add cryptographic assessment storage.

Revision ID: 0003_cryptographic_assessments
Revises: 0002_website_ownership
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_cryptographic_assessments"
down_revision: str | None = "0002_website_ownership"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "assessment_runs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("website_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default="queued",
        ),
        sa.Column(
            "authorization_confirmed_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "authorization_policy_version",
            sa.String(length=32),
            nullable=False,
        ),
        sa.Column(
            "cbom_schema_version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "attempt_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("worker_id", sa.String(length=128), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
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
        sa.CheckConstraint("scope = 'tls'", name="ck_assessment_runs_scope"),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_assessment_runs_status",
        ),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_assessment_runs_attempt_count",
        ),
        sa.ForeignKeyConstraint(
            ["website_id"], ["websites.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"], ["users.id"], ondelete="CASCADE"
        ),
    )
    op.create_index(
        "ix_assessment_runs_requester_created",
        "assessment_runs",
        ["requested_by_user_id", "created_at"],
    )
    op.create_index(
        "ix_assessment_runs_website_created",
        "assessment_runs",
        ["website_id", "created_at"],
    )
    op.create_index(
        "ix_assessment_runs_queue",
        "assessment_runs",
        ["status", "created_at"],
    )

    op.create_table(
        "assessment_observations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("observation_type", sa.String(length=64), nullable=False),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("evidence_sha256", sa.String(length=64), nullable=True),
        sa.UniqueConstraint(
            "assessment_id",
            "id",
            name="uq_assessment_observations_assessment_id",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["assessment_runs.id"], ondelete="CASCADE"
        ),
    )
    op.create_index(
        "ix_assessment_observations_assessment",
        "assessment_observations",
        ["assessment_id"],
    )

    op.create_table(
        "assessment_findings",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("category", sa.String(length=40), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=False),
        sa.Column("title", sa.String(length=200), nullable=False),
        sa.Column("rationale", sa.String(length=2000), nullable=False),
        sa.Column("recommendation", sa.String(length=2000), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "category IN ('post_quantum_risk', 'conventional_vulnerability')",
            name="ck_assessment_findings_category",
        ),
        sa.CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_assessment_findings_severity",
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_assessment_findings_confidence",
        ),
        sa.UniqueConstraint(
            "assessment_id",
            "id",
            name="uq_assessment_findings_assessment_id",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["assessment_runs.id"], ondelete="CASCADE"
        ),
    )
    op.create_index(
        "ix_assessment_findings_assessment_category",
        "assessment_findings",
        ["assessment_id", "category"],
    )

    op.create_table(
        "assessment_finding_evidence",
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("observation_id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.ForeignKeyConstraint(
            ["assessment_id", "finding_id"],
            [
                "assessment_findings.assessment_id",
                "assessment_findings.id",
            ],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["assessment_id", "observation_id"],
            [
                "assessment_observations.assessment_id",
                "assessment_observations.id",
            ],
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_assessment_finding_evidence_observation",
        "assessment_finding_evidence",
        ["assessment_id", "observation_id"],
    )


def downgrade() -> None:
    if sa.inspect(op.get_bind()).has_table("assessment_idempotency_archive"):
        op.drop_table("assessment_idempotency_archive")
    op.drop_index(
        "ix_assessment_finding_evidence_observation",
        table_name="assessment_finding_evidence",
    )
    op.drop_table("assessment_finding_evidence")
    op.drop_index(
        "ix_assessment_findings_assessment_category",
        table_name="assessment_findings",
    )
    op.drop_table("assessment_findings")
    op.drop_index(
        "ix_assessment_observations_assessment",
        table_name="assessment_observations",
    )
    op.drop_table("assessment_observations")
    op.drop_index("ix_assessment_runs_queue", table_name="assessment_runs")
    op.drop_index(
        "ix_assessment_runs_website_created", table_name="assessment_runs"
    )
    op.drop_index(
        "ix_assessment_runs_requester_created",
        table_name="assessment_runs",
    )
    op.drop_table("assessment_runs")
