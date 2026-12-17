"""Add immutable, owner-approved PQC migration packages.

Revision ID: 0012_pqc_migration_packages
Revises: 0011_pqc_migration_simulations
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0012_pqc_migration_packages"
down_revision: str | None = "0011_pqc_migration_simulations"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "digital_twin_pqc_migration_packages",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("simulation_run_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("approved_by_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_twin_version", sa.Integer(), nullable=False),
        sa.Column("simulation_profile_version", sa.String(length=32), nullable=False),
        sa.Column("package_version", sa.String(length=32), nullable=False),
        sa.Column("approval_policy_version", sa.String(length=32), nullable=False),
        sa.Column("change_set", sa.JSON(), nullable=False),
        sa.Column("evidence_snapshot", sa.JSON(), nullable=False),
        sa.Column("manifest_sha256", sa.String(length=64), nullable=False),
        sa.Column(
            "approved_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "source_twin_version >= 1",
            name="ck_digital_twin_migration_packages_twin_version",
        ),
        sa.CheckConstraint(
            "length(manifest_sha256) = 64 AND "
            "manifest_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_digital_twin_migration_packages_hash_postgresql",
        ).ddl_if(dialect="postgresql"),
        sa.CheckConstraint(
            "length(manifest_sha256) = 64 AND "
            "manifest_sha256 NOT GLOB '*[^0-9a-f]*'",
            name="ck_digital_twin_migration_packages_hash_sqlite",
        ).ddl_if(dialect="sqlite"),
        sa.CheckConstraint(
            "json_type(change_set) = 'array' AND "
            "length(CAST(change_set AS BLOB)) <= 32768",
            name="ck_digital_twin_migration_packages_change_set_sqlite",
        ).ddl_if(dialect="sqlite"),
        sa.CheckConstraint(
            "json_type(evidence_snapshot) = 'object' AND "
            "length(CAST(evidence_snapshot AS BLOB)) <= 32768",
            name="ck_digital_twin_migration_packages_evidence_sqlite",
        ).ddl_if(dialect="sqlite"),
        sa.CheckConstraint(
            "jsonb_typeof(change_set::jsonb) = 'array' AND "
            "octet_length(change_set::text) <= 32768",
            name="ck_digital_twin_migration_packages_change_set_postgresql",
        ).ddl_if(dialect="postgresql"),
        sa.CheckConstraint(
            "jsonb_typeof(evidence_snapshot::jsonb) = 'object' AND "
            "octet_length(evidence_snapshot::text) <= 32768",
            name="ck_digital_twin_migration_packages_evidence_postgresql",
        ).ddl_if(dialect="postgresql"),
        sa.ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
            ],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["approved_by_user_id"], ["users.id"], ondelete="RESTRICT"
        ),
        sa.UniqueConstraint(
            "twin_id",
            "simulation_run_id",
            "manifest_sha256",
            name="uq_digital_twin_migration_package_manifest",
        ),
        sa.UniqueConstraint(
            "id", "twin_id", name="uq_digital_twin_migration_package_id_twin"
        ),
    )
    op.create_index(
        "ix_digital_twin_migration_packages_twin_approved",
        "digital_twin_pqc_migration_packages",
        ["twin_id", "approved_at"],
    )
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            CREATE FUNCTION pqc_guard_reject_migration_package_update()
            RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                RAISE EXCEPTION 'approved migration packages are immutable'
                    USING ERRCODE = 'check_violation';
            END;
            $$
            """
        )
        op.execute(
            """
            CREATE TRIGGER trg_digital_twin_migration_package_immutable
            BEFORE UPDATE ON digital_twin_pqc_migration_packages
            FOR EACH ROW
            EXECUTE FUNCTION pqc_guard_reject_migration_package_update()
            """
        )
    elif op.get_bind().dialect.name == "sqlite":
        op.execute(
            """
            CREATE TRIGGER trg_digital_twin_migration_package_immutable
            BEFORE UPDATE ON digital_twin_pqc_migration_packages
            BEGIN
                SELECT RAISE(ABORT, 'approved migration packages are immutable');
            END
            """
        )


def downgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute(
            """
            DROP TRIGGER trg_digital_twin_migration_package_immutable
            ON digital_twin_pqc_migration_packages
            """
        )
        op.execute(
            "DROP FUNCTION pqc_guard_reject_migration_package_update()"
        )
    elif op.get_bind().dialect.name == "sqlite":
        op.execute(
            "DROP TRIGGER trg_digital_twin_migration_package_immutable"
        )
    op.drop_index(
        "ix_digital_twin_migration_packages_twin_approved",
        table_name="digital_twin_pqc_migration_packages",
    )
    op.drop_table("digital_twin_pqc_migration_packages")
