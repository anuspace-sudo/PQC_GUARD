"""Add focused Digital Twin metadata and component graph.

Revision ID: 0009_digital_twin_foundation
Revises: 0008_worker_retry_schedule
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_digital_twin_foundation"
down_revision: str | None = "0008_worker_retry_schedule"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "sqlite":
        input_hash_check = (
            "length(content_sha256) = 64 AND "
            "content_sha256 NOT GLOB '*[^0-9a-f]*'"
        )
    else:
        input_hash_check = (
            "length(content_sha256) = 64 AND "
            "content_sha256 ~ '^[0-9a-f]{64}$'"
        )

    op.create_table(
        "digital_twins",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "status", sa.String(length=16), nullable=False, server_default="partial"
        ),
        sa.Column("version", sa.Integer(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "source_authorization_confirmed_at",
            sa.DateTime(timezone=True),
            nullable=False,
        ),
        sa.Column(
            "source_authorization_policy_version",
            sa.String(length=32),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "status IN ('partial', 'ready', 'failed')",
            name="ck_digital_twins_status",
        ),
        sa.CheckConstraint("version >= 1", name="ck_digital_twins_version"),
        sa.ForeignKeyConstraint(
            ["assessment_id"], ["assessment_runs.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="CASCADE"
        ),
        sa.UniqueConstraint("assessment_id", name="uq_digital_twins_assessment"),
        sa.UniqueConstraint(
            "id", "assessment_id", name="uq_digital_twins_id_assessment"
        ),
    )

    op.create_table(
        "digital_twin_inputs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("filename", sa.String(length=128), nullable=False),
        sa.Column("input_format", sa.String(length=32), nullable=False),
        sa.Column("content_sha256", sa.String(length=64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("file_count", sa.Integer(), nullable=False),
        sa.Column("manifest_count", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint("size_bytes > 0", name="ck_digital_twin_inputs_size"),
        sa.CheckConstraint(
            "file_count > 0 AND file_count <= 256",
            name="ck_digital_twin_inputs_file_count",
        ),
        sa.CheckConstraint(
            "manifest_count >= 0 AND manifest_count <= file_count",
            name="ck_digital_twin_inputs_manifest_count",
        ),
        sa.CheckConstraint(
            input_hash_check,
            name="ck_digital_twin_inputs_sha256",
        ),
        sa.ForeignKeyConstraint(
            ["twin_id"], ["digital_twins.id"], ondelete="CASCADE"
        ),
        sa.UniqueConstraint(
            "twin_id", "content_sha256", name="uq_digital_twin_inputs_hash"
        ),
        sa.UniqueConstraint(
            "twin_id", "id", name="uq_digital_twin_inputs_twin_id"
        ),
    )
    op.create_index(
        "ix_digital_twin_inputs_twin_created",
        "digital_twin_inputs",
        ["twin_id", "created_at"],
    )

    op.create_table(
        "digital_twin_components",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("twin_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("component_key", sa.String(length=128), nullable=False),
        sa.Column("component_type", sa.String(length=32), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("version_constraint", sa.String(length=128), nullable=True),
        sa.Column("algorithm", sa.String(length=128), nullable=True),
        sa.Column("algorithm_family", sa.String(length=32), nullable=True),
        sa.Column("cryptographic_role", sa.String(length=64), nullable=True),
        sa.Column("public_key_algorithm", sa.String(length=64), nullable=True),
        sa.Column("key_size_bits", sa.Integer(), nullable=True),
        sa.Column("signature_algorithm", sa.String(length=128), nullable=True),
        sa.Column("tls_version", sa.String(length=32), nullable=True),
        sa.Column("cipher_suite", sa.String(length=128), nullable=True),
        sa.Column("certificate_details", sa.JSON(), nullable=True),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=False),
        sa.Column("verification_status", sa.String(length=16), nullable=False),
        sa.Column("source_kind", sa.String(length=32), nullable=False),
        sa.Column("source_ref", sa.String(length=512), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "component_type IN "
            "('cryptographic', 'project', 'software_dependency', "
            "'source_file', 'configuration')",
            name="ck_digital_twin_components_type",
        ),
        sa.CheckConstraint(
            "source_kind IN ('assessment_cbom', 'source_input')",
            name="ck_digital_twin_components_source_kind",
        ),
        sa.CheckConstraint(
            "verification_status IN ('verified', 'unverified', 'observed', 'unknown')",
            name="ck_digital_twin_components_verification",
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_digital_twin_components_confidence",
        ),
        sa.CheckConstraint(
            "key_size_bits IS NULL OR key_size_bits > 0",
            name="ck_digital_twin_components_key_size",
        ),
        sa.ForeignKeyConstraint(
            ["twin_id"], ["digital_twins.id"], ondelete="CASCADE"
        ),
        sa.UniqueConstraint(
            "twin_id", "component_key", name="uq_digital_twin_components_key"
        ),
        sa.UniqueConstraint(
            "twin_id", "id", name="uq_digital_twin_components_twin_id"
        ),
    )
    op.create_index(
        "ix_digital_twin_components_twin_type",
        "digital_twin_components",
        ["twin_id", "component_type"],
    )

    op.create_table(
        "digital_twin_dependencies",
        sa.Column("twin_id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("source_component_id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("target_component_id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column(
            "relationship_type",
            sa.String(length=32),
            primary_key=True,
            server_default="declared_dependency",
        ),
        sa.Column("confidence", sa.Numeric(4, 3), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "source_component_id <> target_component_id",
            name="ck_digital_twin_dependencies_distinct_components",
        ),
        sa.CheckConstraint(
            "relationship_type IN ('declared_dependency')",
            name="ck_digital_twin_dependencies_relationship",
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_digital_twin_dependencies_confidence",
        ),
        sa.ForeignKeyConstraint(
            ["twin_id", "source_component_id"],
            ["digital_twin_components.twin_id", "digital_twin_components.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["twin_id", "target_component_id"],
            ["digital_twin_components.twin_id", "digital_twin_components.id"],
            ondelete="CASCADE",
        ),
    )
    op.create_index(
        "ix_digital_twin_dependencies_target",
        "digital_twin_dependencies",
        ["twin_id", "target_component_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_digital_twin_dependencies_target",
        table_name="digital_twin_dependencies",
    )
    op.drop_table("digital_twin_dependencies")
    op.drop_index(
        "ix_digital_twin_components_twin_type",
        table_name="digital_twin_components",
    )
    op.drop_table("digital_twin_components")
    op.drop_index(
        "ix_digital_twin_inputs_twin_created",
        table_name="digital_twin_inputs",
    )
    op.drop_table("digital_twin_inputs")
    op.drop_table("digital_twins")
