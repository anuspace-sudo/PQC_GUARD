from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

AlgorithmFamily = Literal[
    "public_key",
    "key_establishment",
    "signature",
    "symmetric_encryption",
    "hash",
    "unknown",
]

CryptographicRole = Literal[
    "key_establishment",
    "digital_signature",
    "symmetric_encryption",
    "cryptographic_hash",
    "certificate_public_key",
    "certificate_signature",
    "negotiated_cipher_suite",
]

VerificationStatus = Literal["verified", "unverified", "observed", "unknown"]


class CBOMEvidenceReference(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: UUID
    observation_type: str = Field(min_length=1, max_length=64)
    observed_at: datetime
    source: str | None = Field(default=None, max_length=64)
    evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    verification_status: VerificationStatus


class CBOMComponent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bom_ref: str = Field(min_length=1, max_length=80)
    name: str = Field(min_length=1, max_length=200)
    algorithm: str | None = Field(default=None, max_length=128)
    algorithm_family: AlgorithmFamily
    cryptographic_role: CryptographicRole
    public_key_algorithm: str | None = Field(default=None, max_length=64)
    key_size_bits: int | None = Field(default=None, gt=0, le=1_000_000)
    signature_algorithm: str | None = Field(default=None, max_length=128)
    tls_version: str | None = Field(default=None, max_length=32)
    cipher_suite: str | None = Field(default=None, max_length=128)
    certificate_details: dict[str, object] | None = None
    confidence: float = Field(ge=0, le=1)
    verification_status: VerificationStatus
    evidence: list[CBOMEvidenceReference] = Field(min_length=1, max_length=512)


class CBOMTLSNegotiation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    observation_id: UUID
    address: str | None = Field(default=None, max_length=64)
    attempted_tls_version: str | None = Field(default=None, max_length=32)
    handshake_succeeded: bool | None = None
    negotiated_tls_version: str | None = Field(default=None, max_length=32)
    failure_code: str | None = Field(default=None, max_length=64)
    observed_at: datetime
    evidence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class CycloneDXCompatibility(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_schema_version: Literal["1.6"] = "1.6"
    schema_validation: Literal["not_performed"] = "not_performed"


class CBOMDocument(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_id: Literal["pqc-guard-cbom"] = "pqc-guard-cbom"
    schema_version: Literal[1]
    assessment_id: UUID
    generated_at: datetime
    inventory_complete: Literal[False] = False
    cyclonedx_compatibility: CycloneDXCompatibility = Field(
        default_factory=CycloneDXCompatibility
    )
    tls_negotiations: list[CBOMTLSNegotiation] = Field(max_length=512)
    components: list[CBOMComponent] = Field(max_length=512)
