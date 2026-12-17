from datetime import datetime
from decimal import Decimal
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    JSON,
    Numeric,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class DigitalTwin(Base):
    __tablename__ = "digital_twins"
    __table_args__ = (
        CheckConstraint(
            "status IN ('partial', 'ready', 'failed')",
            name="ck_digital_twins_status",
        ),
        CheckConstraint("version >= 1", name="ck_digital_twins_version"),
        UniqueConstraint("assessment_id", name="uq_digital_twins_assessment"),
        UniqueConstraint("id", "assessment_id", name="uq_digital_twins_id_assessment"),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey("assessment_runs.id", ondelete="CASCADE"), nullable=False
    )
    created_by_user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="partial", server_default="partial"
    )
    version: Mapped[int] = mapped_column(
        nullable=False, default=1, server_default=text("1")
    )
    source_authorization_confirmed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    source_authorization_policy_version: Mapped[str] = mapped_column(
        String(32), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class DigitalTwinInput(Base):
    __tablename__ = "digital_twin_inputs"
    __table_args__ = (
        CheckConstraint("size_bytes > 0", name="ck_digital_twin_inputs_size"),
        CheckConstraint(
            "file_count > 0 AND file_count <= 256",
            name="ck_digital_twin_inputs_file_count",
        ),
        CheckConstraint(
            "manifest_count >= 0 AND manifest_count <= file_count",
            name="ck_digital_twin_inputs_manifest_count",
        ),
        CheckConstraint(
            "length(content_sha256) = 64 AND "
            "content_sha256 NOT GLOB '*[^0-9a-f]*'",
            name="ck_digital_twin_inputs_sha256",
        ).ddl_if(dialect="sqlite"),
        CheckConstraint(
            "length(content_sha256) = 64 AND "
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_digital_twin_inputs_sha256_postgresql",
        ).ddl_if(dialect="postgresql"),
        UniqueConstraint(
            "twin_id", "content_sha256", name="uq_digital_twin_inputs_hash"
        ),
        UniqueConstraint("twin_id", "id", name="uq_digital_twin_inputs_twin_id"),
        Index("ix_digital_twin_inputs_twin_created", "twin_id", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    twin_id: Mapped[UUID] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), nullable=False
    )
    filename: Mapped[str] = mapped_column(String(128), nullable=False)
    input_format: Mapped[str] = mapped_column(String(32), nullable=False)
    content_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(nullable=False)
    file_count: Mapped[int] = mapped_column(nullable=False)
    manifest_count: Mapped[int] = mapped_column(nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DigitalTwinComponent(Base):
    __tablename__ = "digital_twin_components"
    __table_args__ = (
        CheckConstraint(
            "component_type IN "
            "('cryptographic', 'project', 'software_dependency', "
            "'source_file', 'configuration')",
            name="ck_digital_twin_components_type",
        ),
        CheckConstraint(
            "source_kind IN ('assessment_cbom', 'source_input')",
            name="ck_digital_twin_components_source_kind",
        ),
        CheckConstraint(
            "verification_status IN ('verified', 'unverified', 'observed', 'unknown')",
            name="ck_digital_twin_components_verification",
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_digital_twin_components_confidence",
        ),
        CheckConstraint(
            "key_size_bits IS NULL OR key_size_bits > 0",
            name="ck_digital_twin_components_key_size",
        ),
        UniqueConstraint(
            "twin_id", "component_key", name="uq_digital_twin_components_key"
        ),
        UniqueConstraint(
            "twin_id", "id", name="uq_digital_twin_components_twin_id"
        ),
        Index("ix_digital_twin_components_twin_type", "twin_id", "component_type"),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    twin_id: Mapped[UUID] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), nullable=False
    )
    component_key: Mapped[str] = mapped_column(String(128), nullable=False)
    component_type: Mapped[str] = mapped_column(String(32), nullable=False)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    version_constraint: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    algorithm: Mapped[str | None] = mapped_column(String(128), nullable=True)
    algorithm_family: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cryptographic_role: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    public_key_algorithm: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    key_size_bits: Mapped[int | None] = mapped_column(Integer, nullable=True)
    signature_algorithm: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    tls_version: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cipher_suite: Mapped[str | None] = mapped_column(String(128), nullable=True)
    certificate_details: Mapped[dict[str, object] | None] = mapped_column(
        JSON, nullable=True
    )
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3), nullable=False)
    verification_status: Mapped[str] = mapped_column(String(16), nullable=False)
    source_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(512), nullable=False)
    evidence: Mapped[dict[str, object]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DigitalTwinDependency(Base):
    __tablename__ = "digital_twin_dependencies"
    __table_args__ = (
        CheckConstraint(
            "source_component_id <> target_component_id",
            name="ck_digital_twin_dependencies_distinct_components",
        ),
        CheckConstraint(
            "relationship_type IN ('declared_dependency')",
            name="ck_digital_twin_dependencies_relationship",
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_digital_twin_dependencies_confidence",
        ),
        ForeignKeyConstraint(
            ["twin_id", "source_component_id"],
            [
                "digital_twin_components.twin_id",
                "digital_twin_components.id",
            ],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["twin_id", "target_component_id"],
            [
                "digital_twin_components.twin_id",
                "digital_twin_components.id",
            ],
            ondelete="CASCADE",
        ),
        Index("ix_digital_twin_dependencies_target", "twin_id", "target_component_id"),
    )

    twin_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True
    )
    source_component_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True
    )
    target_component_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True
    )
    relationship_type: Mapped[str] = mapped_column(
        String(32), primary_key=True, default="declared_dependency"
    )
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3), nullable=False)
    evidence: Mapped[dict[str, object]] = mapped_column(
        JSON, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DigitalTwinBenchmarkExecution(Base):
    __tablename__ = "digital_twin_benchmark_executions"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'cancelling', 'completed', "
            "'failed', 'cancelled')",
            name="ck_digital_twin_benchmark_executions_status",
        ),
        CheckConstraint(
            "attempt_count >= 0 AND attempt_count <= 3",
            name="ck_digital_twin_benchmark_executions_attempt_count",
        ),
        UniqueConstraint("id", "twin_id", name="uq_digital_twin_execution_id_twin"),
        UniqueConstraint("lease_token", name="uq_digital_twin_execution_lease_token"),
        Index(
            "ix_digital_twin_benchmark_executions_simulation",
            "simulation_run_id",
            "status",
        ),
        Index(
            "ix_digital_twin_benchmark_executions_queue",
            "status",
            "created_at",
        ),
        Index(
            "ix_digital_twin_benchmark_executions_lease",
            "status",
            "lease_expires_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    twin_id: Mapped[UUID] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), nullable=False
    )
    requested_by_user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    simulation_run_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("digital_twin_pqc_simulation_runs.id", ondelete="CASCADE"),
        nullable=True,
    )
    profile_id: Mapped[str] = mapped_column(String(64), nullable=False)
    profile_version: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="queued", server_default="queued"
    )
    execution_authorized_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    parameters: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    environment: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)
    runner_image_digest: Mapped[str | None] = mapped_column(
        String(128), nullable=True
    )
    worker_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    attempt_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class DigitalTwinBenchmarkMeasurement(Base):
    __tablename__ = "digital_twin_benchmark_measurements"
    __table_args__ = (
        ForeignKeyConstraint(
            ["execution_id", "twin_id"],
            [
                "digital_twin_benchmark_executions.id",
                "digital_twin_benchmark_executions.twin_id",
            ],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["twin_id", "component_id"],
            ["digital_twin_components.twin_id", "digital_twin_components.id"],
            ondelete="CASCADE",
        ),
        Index(
            "ix_digital_twin_benchmark_measurements_execution",
            "execution_id",
        ),
        Index(
            "ix_digital_twin_benchmark_measurements_component",
            "twin_id",
            "component_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    execution_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    twin_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    component_id: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    operation_key: Mapped[str] = mapped_column(String(64), nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    parameters: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    metrics: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DigitalTwinPqcSimulationRun(Base):
    __tablename__ = "digital_twin_pqc_simulation_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'partial', 'failed')",
            name="ck_digital_twin_pqc_simulations_status",
        ),
        UniqueConstraint("id", "twin_id", name="uq_digital_twin_pqc_simulation_id_twin"),
        Index(
            "uq_digital_twin_active_pqc_simulation",
            "twin_id",
            unique=True,
            sqlite_where=text("status IN ('queued', 'running')"),
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    twin_id: Mapped[UUID] = mapped_column(
        ForeignKey("digital_twins.id", ondelete="CASCADE"), nullable=False
    )
    requested_by_user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="RESTRICT"), nullable=False
    )
    source_twin_version: Mapped[int] = mapped_column(Integer, nullable=False)
    profile_version: Mapped[str] = mapped_column(String(32), nullable=False)
    authorization_confirmed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    authorization_policy_version: Mapped[str] = mapped_column(
        String(32), nullable=False
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="queued", server_default="queued"
    )
    environment: Mapped[dict[str, object] | None] = mapped_column(JSON, nullable=True)
    runner_image_digest: Mapped[str | None] = mapped_column(String(128), nullable=True)
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class DigitalTwinPqcMigrationRecommendation(Base):
    __tablename__ = "digital_twin_pqc_recommendations"
    __table_args__ = (
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_digital_twin_pqc_recommendations_confidence",
        ),
        ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
            ],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["twin_id", "component_id"],
            ["digital_twin_components.twin_id", "digital_twin_components.id"],
            ondelete="CASCADE",
        ),
        Index("ix_digital_twin_pqc_recommendations_run", "simulation_run_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    simulation_run_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    twin_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    component_id: Mapped[UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    original_algorithm: Mapped[str | None] = mapped_column(String(128))
    original_role: Mapped[str | None] = mapped_column(String(64))
    proposed_algorithm: Mapped[str | None] = mapped_column(String(32))
    parameter_set: Mapped[str | None] = mapped_column(String(32))
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3), nullable=False)
    supported_by_evidence: Mapped[bool] = mapped_column(nullable=False)
    evidence: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    compatibility_considerations: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DigitalTwinPqcBenchmarkComparison(Base):
    __tablename__ = "digital_twin_pqc_benchmark_comparisons"
    __table_args__ = (
        ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
            ],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["classical_execution_id", "twin_id"],
            [
                "digital_twin_benchmark_executions.id",
                "digital_twin_benchmark_executions.twin_id",
            ],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["pqc_execution_id", "twin_id"],
            [
                "digital_twin_benchmark_executions.id",
                "digital_twin_benchmark_executions.twin_id",
            ],
            ondelete="CASCADE",
        ),
        Index("ix_digital_twin_pqc_comparisons_run", "simulation_run_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    simulation_run_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    twin_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    classical_execution_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    pqc_execution_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    comparison_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    operation_key: Mapped[str] = mapped_column(String(64), nullable=False)
    classical_metrics: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    pqc_metrics: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    derived_metrics: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    environment_comparable: Mapped[bool] = mapped_column(nullable=False)
    limitation: Mapped[str | None] = mapped_column(String(512))


class DigitalTwinPqcImpactReport(Base):
    __tablename__ = "digital_twin_pqc_impact_reports"
    __table_args__ = (
        ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
            ],
            ondelete="CASCADE",
        ),
        UniqueConstraint("simulation_run_id", name="uq_digital_twin_pqc_impact_run"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    simulation_run_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    twin_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    report_version: Mapped[str] = mapped_column(String(32), nullable=False)
    findings: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class DigitalTwinPqcMigrationPackage(Base):
    __tablename__ = "digital_twin_pqc_migration_packages"
    __table_args__ = (
        CheckConstraint(
            "source_twin_version >= 1",
            name="ck_digital_twin_migration_packages_twin_version",
        ),
        CheckConstraint(
            "length(manifest_sha256) = 64 AND "
            "manifest_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_digital_twin_migration_packages_hash_postgresql",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "length(manifest_sha256) = 64 AND "
            "manifest_sha256 NOT GLOB '*[^0-9a-f]*'",
            name="ck_digital_twin_migration_packages_hash_sqlite",
        ).ddl_if(dialect="sqlite"),
        CheckConstraint(
            "json_type(change_set) = 'array' AND "
            "length(CAST(change_set AS BLOB)) <= 32768",
            name="ck_digital_twin_migration_packages_change_set_sqlite",
        ).ddl_if(dialect="sqlite"),
        CheckConstraint(
            "json_type(evidence_snapshot) = 'object' AND "
            "length(CAST(evidence_snapshot AS BLOB)) <= 32768",
            name="ck_digital_twin_migration_packages_evidence_sqlite",
        ).ddl_if(dialect="sqlite"),
        CheckConstraint(
            "jsonb_typeof(change_set::jsonb) = 'array' AND "
            "octet_length(change_set::text) <= 32768",
            name="ck_digital_twin_migration_packages_change_set_postgresql",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "jsonb_typeof(evidence_snapshot::jsonb) = 'object' AND "
            "octet_length(evidence_snapshot::text) <= 32768",
            name="ck_digital_twin_migration_packages_evidence_postgresql",
        ).ddl_if(dialect="postgresql"),
        ForeignKeyConstraint(
            ["simulation_run_id", "twin_id"],
            [
                "digital_twin_pqc_simulation_runs.id",
                "digital_twin_pqc_simulation_runs.twin_id",
            ],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["approved_by_user_id"],
            ["users.id"],
            ondelete="RESTRICT",
        ),
        UniqueConstraint(
            "twin_id",
            "simulation_run_id",
            "manifest_sha256",
            name="uq_digital_twin_migration_package_manifest",
        ),
        UniqueConstraint(
            "id", "twin_id", name="uq_digital_twin_migration_package_id_twin"
        ),
        Index(
            "ix_digital_twin_migration_packages_twin_approved",
            "twin_id",
            "approved_at",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid4
    )
    twin_id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), nullable=False)
    simulation_run_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), nullable=False
    )
    approved_by_user_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), nullable=False
    )
    source_twin_version: Mapped[int] = mapped_column(Integer, nullable=False)
    simulation_profile_version: Mapped[str] = mapped_column(
        String(32), nullable=False
    )
    package_version: Mapped[str] = mapped_column(String(32), nullable=False)
    approval_policy_version: Mapped[str] = mapped_column(String(32), nullable=False)
    change_set: Mapped[list[dict[str, object]]] = mapped_column(
        JSON, nullable=False
    )
    evidence_snapshot: Mapped[dict[str, object]] = mapped_column(
        JSON, nullable=False
    )
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    approved_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
