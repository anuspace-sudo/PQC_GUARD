import hashlib
import hmac
import json
from datetime import datetime
from decimal import Decimal
from uuid import UUID, uuid4

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    event,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    JSON,
    Numeric,
    String,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.orm import Mapped, Session, mapped_column, validates

from app.models.base import Base

MAX_ASSESSMENT_EVIDENCE_BYTES = 16_384
MAX_ASSESSMENT_EVIDENCE_DEPTH = 32
MAX_ASSESSMENT_EVIDENCE_DATABASE_BYTES = 65_536


def _validate_json_value(value: object, depth: int = 0) -> None:
    if depth > MAX_ASSESSMENT_EVIDENCE_DEPTH:
        raise ValueError("Assessment evidence is nested too deeply")
    if isinstance(value, dict):
        if not all(isinstance(key, str) for key in value):
            raise ValueError("Assessment evidence object keys must be strings")
        for nested_value in value.values():
            _validate_json_value(nested_value, depth + 1)
    elif isinstance(value, list):
        for nested_value in value:
            _validate_json_value(nested_value, depth + 1)
    elif value is None or isinstance(value, (str, bool, int, float)):
        return
    else:
        raise ValueError("Assessment evidence must contain valid JSON values")


def _canonical_evidence(value: object) -> bytes:
    if not isinstance(value, dict):
        raise ValueError("Assessment evidence must be a JSON object")
    _validate_json_value(value)
    try:
        encoded = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError, RecursionError) as exc:
        raise ValueError("Assessment evidence must contain valid JSON values") from exc
    if len(encoded) > MAX_ASSESSMENT_EVIDENCE_BYTES:
        raise ValueError("Assessment evidence exceeds the size limit")
    return encoded


class AssessmentRun(Base):
    __tablename__ = "assessment_runs"
    __table_args__ = (
        CheckConstraint(
            "scope = 'tls'",
            name="ck_assessment_runs_scope",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'completed', 'failed')",
            name="ck_assessment_runs_status",
        ),
        CheckConstraint(
            "attempt_count >= 0",
            name="ck_assessment_runs_attempt_count",
        ),
        CheckConstraint(
            "idempotency_key_hash IS NULL OR "
            "(length(idempotency_key_hash) = 64 AND "
            "idempotency_key_hash ~ '^[0-9a-f]{64}$')",
            name="ck_assessment_runs_idempotency_hash_hex",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "idempotency_key_hash IS NULL OR "
            "(length(idempotency_key_hash) = 64 AND "
            "idempotency_key_hash NOT GLOB '*[^0-9a-f]*')",
            name="ck_assessment_runs_idempotency_hash_hex_sqlite",
        ).ddl_if(dialect="sqlite"),
        Index(
            "ix_assessment_runs_requester_created",
            "requested_by_user_id",
            "created_at",
        ),
        Index(
            "ix_assessment_runs_website_created",
            "website_id",
            "created_at",
        ),
        Index("ix_assessment_runs_queue", "status", "created_at"),
        Index(
            "ix_assessment_runs_queue_due",
            "status",
            "next_attempt_at",
            "created_at",
        ),
        Index(
            "ix_assessment_runs_lease_expiry",
            "status",
            "lease_expires_at",
        ),
        UniqueConstraint(
            "lease_token",
            name="uq_assessment_runs_lease_token",
        ),
        Index(
            "uq_assessment_runs_requester_idempotency",
            "requested_by_user_id",
            "idempotency_key_hash",
            unique=True,
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    website_id: Mapped[UUID] = mapped_column(
        ForeignKey("websites.id", ondelete="CASCADE"), nullable=False
    )
    requested_by_user_id: Mapped[UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    idempotency_key_hash: Mapped[str | None] = mapped_column(
        String(64), nullable=True
    )
    scope: Mapped[str] = mapped_column(String(32), nullable=False, default="tls")
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="queued", server_default="queued"
    )
    authorization_confirmed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    authorization_policy_version: Mapped[str] = mapped_column(
        String(32), nullable=False
    )
    cbom_schema_version: Mapped[int] = mapped_column(
        nullable=False, default=1, server_default=text("1")
    )
    attempt_count: Mapped[int] = mapped_column(
        nullable=False, default=0, server_default=text("0")
    )
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )
    worker_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    lease_token: Mapped[UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    failure_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False,
    )


class AssessmentObservation(Base):
    __tablename__ = "assessment_observations"
    __table_args__ = (
        UniqueConstraint(
            "assessment_id",
            "id",
            name="uq_assessment_observations_assessment_id",
        ),
        CheckConstraint(
            "length(evidence_sha256) = 64 AND "
            "evidence_sha256 ~ '^[0-9a-f]{64}$'",
            name="ck_assessment_observations_evidence_sha256_hex",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "length(evidence_sha256) = 64 AND "
            "evidence_sha256 NOT GLOB '*[^0-9a-f]*'",
            name="ck_assessment_observations_evidence_sha256_hex_sqlite",
        ).ddl_if(dialect="sqlite"),
        CheckConstraint(
            "pqc_guard_assessment_evidence_is_valid(evidence)",
            name="ck_assessment_observations_evidence_valid",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "json_type(evidence) = 'object' AND "
            f"length(CAST(evidence AS BLOB)) <= "
            f"{MAX_ASSESSMENT_EVIDENCE_DATABASE_BYTES}",
            name="ck_assessment_observations_evidence_valid_sqlite",
        ).ddl_if(dialect="sqlite"),
        Index("ix_assessment_observations_assessment", "assessment_id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey("assessment_runs.id", ondelete="CASCADE"), nullable=False
    )
    observation_type: Mapped[str] = mapped_column(String(64), nullable=False)
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    evidence: Mapped[dict[str, object]] = mapped_column(
        JSON, nullable=False
    )
    evidence_sha256: Mapped[str] = mapped_column(String(64), nullable=False)

    @validates("evidence")
    def validate_evidence(
        self, key: str, value: dict[str, object]
    ) -> dict[str, object]:
        if key != "evidence":
            raise ValueError("Unexpected assessment evidence field")
        encoded = _canonical_evidence(value)
        self.evidence_sha256 = hashlib.sha256(encoded).hexdigest()
        return value


class AssessmentFinding(Base):
    __tablename__ = "assessment_findings"
    __table_args__ = (
        CheckConstraint(
            "category IN ('post_quantum_risk', 'conventional_vulnerability')",
            name="ck_assessment_findings_category",
        ),
        CheckConstraint(
            "severity IN ('info', 'low', 'medium', 'high', 'critical')",
            name="ck_assessment_findings_severity",
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1",
            name="ck_assessment_findings_confidence",
        ),
        CheckConstraint(
            "description ~ '[^[:space:]]'",
            name="ck_assessment_findings_description_nonblank",
        ).ddl_if(dialect="postgresql"),
        CheckConstraint(
            "length(trim(description, ' ' || char(9) || char(10) || "
            "char(11) || char(12) || char(13))) > 0",
            name="ck_assessment_findings_description_nonblank_sqlite",
        ).ddl_if(dialect="sqlite"),
        UniqueConstraint(
            "assessment_id",
            "id",
            name="uq_assessment_findings_assessment_id",
        ),
        UniqueConstraint(
            "assessment_id",
            "code",
            name="uq_assessment_findings_assessment_code",
        ),
        Index(
            "ix_assessment_findings_assessment_category",
            "assessment_id",
            "category",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid4)
    assessment_id: Mapped[UUID] = mapped_column(
        ForeignKey("assessment_runs.id", ondelete="CASCADE"), nullable=False
    )
    category: Mapped[str] = mapped_column(String(40), nullable=False)
    code: Mapped[str] = mapped_column(String(64), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[Decimal] = mapped_column(Numeric(4, 3), nullable=False)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(String(2000), nullable=False)
    rationale: Mapped[str] = mapped_column(String(2000), nullable=False)
    recommendation: Mapped[str] = mapped_column(String(2000), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AssessmentFindingEvidence(Base):
    __tablename__ = "assessment_finding_evidence"
    __table_args__ = (
        ForeignKeyConstraint(
            ["assessment_id", "finding_id"],
            ["assessment_findings.assessment_id", "assessment_findings.id"],
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["assessment_id", "observation_id"],
            [
                "assessment_observations.assessment_id",
                "assessment_observations.id",
            ],
            ondelete="CASCADE",
        ),
        Index(
            "ix_assessment_finding_evidence_observation",
            "assessment_id",
            "observation_id",
        ),
    )

    assessment_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True
    )
    finding_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True
    )
    observation_id: Mapped[UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True
    )


@event.listens_for(Session, "before_flush")
def _validate_assessment_evidence_digest(
    session: Session, _flush_context: object, _instances: object
) -> None:
    del _flush_context, _instances
    for observation in list(session.new) + list(session.dirty):
        if not isinstance(observation, AssessmentObservation):
            continue
        digest = hashlib.sha256(_canonical_evidence(observation.evidence)).hexdigest()
        if not isinstance(observation.evidence_sha256, str) or not hmac.compare_digest(
            observation.evidence_sha256, digest
        ):
            raise ValueError("Assessment evidence digest does not match its content")
