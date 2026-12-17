from datetime import datetime
from decimal import Decimal
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.cbom import CBOMDocument, CBOMEvidenceReference


class AssessmentReportSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    assessment_id: UUID
    status: Literal["completed"] = "completed"
    scope: Literal["tls"] = "tls"
    created_at: datetime
    completed_at: datetime | None
    observation_count: int = Field(ge=0)
    component_count: int = Field(ge=0)
    post_quantum_risk_count: int = Field(ge=0)
    conventional_finding_count: int = Field(ge=0)


class AssessmentReportFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID
    code: str
    category: Literal["post_quantum_risk", "conventional_vulnerability"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    confidence: Decimal = Field(ge=0, le=1)
    title: str
    description: str
    technical_rationale: str
    recommendation: str
    created_at: datetime
    evidence: list[CBOMEvidenceReference]


class AssessmentReportResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: AssessmentReportSummary
    cbom: CBOMDocument
    post_quantum_risks: list[AssessmentReportFinding]
    conventional_findings: list[AssessmentReportFinding]
    evidence_references: list[CBOMEvidenceReference]
    recommendations: list[str]
    scope_limitations: list[str]
