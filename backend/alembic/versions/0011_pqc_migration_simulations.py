"""Persist Digital Twin PQC simulations and impact analysis.

Revision ID: 0011_pqc_migration_simulations
Revises: 0010_digital_twin_benchmarks
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011_pqc_migration_simulations"
down_revision: str | None = "0010_digital_twin_benchmarks"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "digital_twin_pqc_simulation_runs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_by_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_twin_version", sa.Integer(), nullable=False),
        sa.Column("profile_version", sa.String(length=32), nullable=False),
        sa.Column(
            "authorization_confirmed_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column("authorization_policy_version", sa.String(length=32), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default="queued",
        ),
        sa.Column("environment", sa.JSON(), nullable=True),
        sa.Column("runner_image_digest", sa.String(length=128), nullable=True),
        sa.Column("failure_code", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_digital_twin_pqc_simulations_status",
        ),
        sa.CheckConstraint(
            "source_twin_version >= 1",
            name="ck_digital_twin_pqc_simulations_twin_version",
        ),
        sa.ForeignKeyConstraint(
            ["twin_id"], ["digital_twins.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["requested_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "id", "twin_id", name="uq_digital_twin_pqc_simulation_id_twin"
        ),
    )
    op.create_index(
        "ix_digital_twin_pqc_simulations_twin_created",
        "digital_twin_pqc_simulation_runs",
        ["twin_id", "created_at"],
    )
    op.create_index(
        "uq_digital_twin_active_pqc_simulation",
        "digital_twin_pqc_simulation_runs",
        ["twin_id"],
        unique=True,
        sqlite_where=sa.text("status IN ('queued', 'running')"),
        postgresql_where=sa.text("status IN ('queued', 'running')"),
    )

    with op.batch_alter_table("digital_twin_benchmark_executions") as batch:
        batch.add_column(
            sa.Column("simulation_run_id", sa.Uuid(as_uuid=True), nullable=True)
        )
        batch.create_foreign_key(
            "fk_digital_twin_benchmarks_simulation_run",
            "digital_twin_pqc_simulation_runs",
            ["simulation_run_id"],
            ["id"],
            ondelete="CASCADE",
        )
        batch.create_index(
            "ix_digital_twin_benchmark_executions_simulation",
            ["simulation_run_id", "status"],
        )

    op.create_table(
        "digital_twin_pqc_recommendations",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("simulation_run_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("component_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("original_algorithm", sa.String(length=128), nullable=True),
        sa.Column("original_role", sa.String(length=64), nullable=True),
        sa.Column("proposed_algorithm", sa.String(length=32), nullable=True),
        sa.Column("parameter_set", sa.String(length=32), nullable=True),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=False),
        sa.Column("supported_by_evidence", sa.Boolean(), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("compatibility_considerations", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_digital_twin_pqc_recommendations_confidence",
        ),
        sa.ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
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
        "ix_digital_twin_pqc_recommendations_run",
        "digital_twin_pqc_recommendations",
        ["simulation_run_id"],
    )

    op.create_table(
        "digital_twin_pqc_benchmark_comparisons",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("simulation_run_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("classical_execution_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("pqc_execution_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("comparison_kind", sa.String(length=32), nullable=False),
        sa.Column("operation_key", sa.String(length=64), nullable=False),
        sa.Column("classical_metrics", sa.JSON(), nullable=False),
        sa.Column("pqc_metrics", sa.JSON(), nullable=False),
        sa.Column("derived_metrics", sa.JSON(), nullable=False),
        sa.Column("environment_comparable", sa.Boolean(), nullable=False),
        sa.Column("limitation", sa.String(length=512), nullable=True),
        sa.ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
            ],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["classical_execution_id", "twin_id"],
            [
                "digital_twin_benchmark_executions.id",
                "digital_twin_benchmark_executions.twin_id",
            ],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["pqc_execution_id", "twin_id"],
            [
                "digital_twin_benchmark_executions.id",
                "digital_twin_benchmark_executions.twin_id",
            ],
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_digital_twin_pqc_comparisons_run",
        "digital_twin_pqc_benchmark_comparisons",
        ["simulation_run_id"],
    )

    op.create_table(
        "digital_twin_pqc_impact_reports",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("simulation_run_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("report_version", sa.String(length=32), nullable=False),
        sa.Column("findings", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
            ],
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint(
            "simulation_run_id", name="uq_digital_twin_pqc_impact_run"
        ),
    )


def downgrade() -> None:
    op.drop_table("digital_twin_pqc_impact_reports")
    op.drop_index(
        "ix_digital_twin_pqc_comparisons_run",
        table_name="digital_twin_pqc_benchmark_comparisons",
    )
    op.drop_table("digital_twin_pqc_benchmark_comparisons")
    op.drop_index(
        "ix_digital_twin_pqc_recommendations_run",
        table_name="digital_twin_pqc_recommendations",
    )
    op.drop_table("digital_twin_pqc_recommendations")
    with op.batch_alter_table("digital_twin_benchmark_executions") as batch:
        batch.drop_index("ix_digital_twin_benchmark_executions_simulation")
        batch.drop_constraint(
            "fk_digital_twin_benchmarks_simulation_run", type_="foreignkey"
        )
        batch.drop_column("simulation_run_id")
    op.drop_index(
        "uq_digital_twin_active_pqc_simulation",
        table_name="digital_twin_pqc_simulation_runs",
    )
    op.drop_index(
        "ix_digital_twin_pqc_simulations_twin_created",
        table_name="digital_twin_pqc_simulation_runs",
    )
    op.drop_table("digital_twin_pqc_simulation_runs")
