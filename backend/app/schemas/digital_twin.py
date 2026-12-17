from datetime import datetime
from decimal import Decimal
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, field_validator

TwinStatus = Literal["partial", "ready", "failed"]
TwinComponentType = Literal[
    "cryptographic",
    "project",
    "software_dependency",
    "source_file",
    "configuration",
]


class DigitalTwinCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_authorization_confirmed: Literal[True]


class DigitalTwinInputResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    filename: str
    input_format: str
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int
    file_count: int
    manifest_count: int
    created_at: datetime


class DigitalTwinComponentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    component_key: str
    component_type: TwinComponentType
    name: str
    version_constraint: str | None
    algorithm: str | None
    algorithm_family: str | None
    cryptographic_role: str | None
    public_key_algorithm: str | None
    key_size_bits: int | None = Field(default=None, gt=0)
    signature_algorithm: str | None
    tls_version: str | None
    cipher_suite: str | None
    certificate_details: dict[str, object] | None
    confidence: Decimal = Field(ge=0, le=1)
    verification_status: Literal["verified", "unverified", "observed", "unknown"]
    source_kind: Literal["assessment_cbom", "source_input"]
    source_ref: str
    evidence: dict[str, object]
    created_at: datetime


class DigitalTwinDependencyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    source_component_id: UUID
    target_component_id: UUID
    relationship_type: Literal["declared_dependency"]
    confidence: Decimal = Field(ge=0, le=1)
    evidence: dict[str, object]
    created_at: datetime


class DigitalTwinResponse(BaseModel):
    id: UUID
    assessment_id: UUID
    status: TwinStatus
    version: int = Field(ge=1)
    inventory_complete: Literal[False] = False
    source_authorization_policy_version: str
    created_at: datetime
    updated_at: datetime
    limitations: list[str]
    inputs: list[DigitalTwinInputResponse]
    components: list[DigitalTwinComponentResponse]
    dependencies: list[DigitalTwinDependencyResponse]


class DigitalTwinListItem(BaseModel):
    id: UUID
    assessment_id: UUID
    status: TwinStatus
    version: int = Field(ge=1)
    component_count: int = Field(ge=0)
    created_at: datetime


class BenchmarkProfileResponse(BaseModel):
    id: str
    version: str
    name: str
    algorithm: str
    parameters: dict[str, Any]
    operations: list[dict[str, str]]
    library_versions: dict[str, str]
    warmup_iterations: int = Field(ge=0)
    samples_per_repetition: int = Field(ge=1)
    repetitions: int = Field(ge=1)


class BenchmarkExecutionCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    profile_id: str = Field(min_length=1, max_length=64)
    execution_authorization_confirmed: Literal[True]
    component_ids: list[UUID] = Field(default_factory=list, max_length=8)

    @field_validator("component_ids")
    @classmethod
    def validate_component_ids(cls, value: list[UUID]) -> list[UUID]:
        if len(set(value)) != len(value):
            raise ValueError("Component identifiers must be unique")
        return value


class BenchmarkMetrics(BaseModel):
    average_latency_ms: float | None = Field(default=None, ge=0)
    median_latency_ms: float | None = Field(default=None, ge=0)
    p95_latency_ms: float | None = Field(default=None, ge=0)
    operations_per_second: float | None = Field(default=None, ge=0)
    cpu_usage_percent: float | None = Field(default=None, ge=0)
    peak_memory_bytes: int | None = Field(default=None, ge=0)
    public_key_size_bytes: int | None = Field(default=None, ge=0)
    private_key_size_bytes: int | None = Field(default=None, ge=0)
    ciphertext_size_bytes: int | None = Field(default=None, ge=0)
    signature_size_bytes: int | None = Field(default=None, ge=0)
    successful_operations: int = Field(ge=0)
    failed_operations: int = Field(ge=0)
    failure_codes: list[str] = Field(default_factory=list)
    error_rate: float = Field(ge=0, le=1)
    sample_count: int = Field(ge=0)
    measurement_wall_seconds: float = Field(ge=0)
    cpu_time_seconds: float = Field(ge=0)
    unavailable_metrics: list[str]


class BenchmarkMeasurementResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    component_id: UUID | None
    operation_key: str
    algorithm: str
    parameters: dict[str, Any]
    metrics: BenchmarkMetrics
    created_at: datetime


class BenchmarkExecutionResponse(BaseModel):
    id: UUID
    twin_id: UUID
    profile_id: str
    profile_version: str
    status: Literal[
        "queued", "running", "cancelling", "completed", "failed", "cancelled"
    ]
    parameters: dict[str, Any]
    environment: dict[str, Any] | None
    runner_image_digest: str | None
    attempt_count: int = Field(ge=0)
    failure_code: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    measurements: list[BenchmarkMeasurementResponse]


class PqcSimulationCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    simulation_authorization_confirmed: Literal[True]


class PqcMigrationRecommendationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    component_id: UUID | None
    original_algorithm: str | None
    original_role: str | None
    proposed_algorithm: str | None
    parameter_set: str | None
    confidence: Decimal = Field(ge=0, le=1)
    supported_by_evidence: bool
    evidence: dict[str, object]
    compatibility_considerations: list[str]


class PqcBenchmarkComparisonResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    classical_execution_id: UUID
    pqc_execution_id: UUID
    comparison_kind: str
    operation_key: str
    classical_metrics: dict[str, object]
    pqc_metrics: dict[str, object]
    derived_metrics: dict[str, object]
    environment_comparable: bool
    limitation: str | None


class PqcImpactReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    report_version: str
    findings: dict[str, object]
    created_at: datetime


class PqcMigrationPackageCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner_approval_confirmed: Literal[True]
    recommendation_ids: list[UUID] = Field(min_length=1, max_length=64)

    @field_validator("recommendation_ids")
    @classmethod
    def validate_recommendation_ids(cls, value: list[UUID]) -> list[UUID]:
        if len(set(value)) != len(value):
            raise ValueError("Recommendation identifiers must be unique")
        return value


class PqcMigrationPackageChangeItem(BaseModel):
    recommendation_id: UUID
    component_id: UUID
    component_name: str
    source_ref: str
    original_algorithm: str | None
    original_role: str
    target_algorithm: Literal[
        "ML-KEM-512",
        "ML-KEM-768",
        "ML-KEM-1024",
        "ML-DSA-44",
        "ML-DSA-65",
        "ML-DSA-87",
    ]
    parameter_set: str
    confidence: Decimal = Field(ge=0, le=1)
    evidence: dict[str, object]
    compatibility_considerations: list[str]


class PqcMigrationPackageResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    twin_id: UUID
    simulation_run_id: UUID
    approved_by_user_id: UUID
    source_twin_version: int = Field(ge=1)
    simulation_profile_version: str
    package_version: str
    approval_policy_version: str
    change_set: list[PqcMigrationPackageChangeItem]
    evidence_snapshot: dict[str, object]
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved_at: datetime
    execution_status: Literal["not_configured"] = "not_configured"
    backup_status: Literal["not_created"] = "not_created"
    rollback_status: Literal["unavailable"] = "unavailable"


class PqcSimulationResponse(BaseModel):
    id: UUID
    twin_id: UUID
    source_twin_version: int
    profile_version: str
    status: Literal["queued", "running", "completed", "partial", "failed"]
    failure_code: str | None
    environment: dict[str, object] | None
    runner_image_digest: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None
    benchmark_executions: list[BenchmarkExecutionResponse]
    recommendations: list[PqcMigrationRecommendationResponse]
    comparisons: list[PqcBenchmarkComparisonResponse]
    impact_report: PqcImpactReportResponse | None
