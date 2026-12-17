from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import (
    AssessmentFinding,
    AssessmentFindingEvidence,
    AssessmentObservation,
    AssessmentRun,
)
from app.models.website import Website
from app.schemas.cbom import CBOMEvidenceReference
from app.schemas.report import (
    AssessmentReportFinding,
    AssessmentReportResponse,
    AssessmentReportSummary,
)
from app.services.cbom.generator import (
    build_cbom,
    evidence_reference_for_observation,
)

SCOPE_LIMITATIONS = [
    "This assessment inspects TLS on TCP port 443 only; it does not send HTTP "
    "requests, follow redirects, crawl pages, inspect source code or dependencies, "
    "or assess other ports.",
    "Cipher suites in this report were negotiated in individual handshakes. "
    "They are not an exhaustive inventory of server-supported suites.",
    "Only TLS 1.2 and TLS 1.3 handshakes are attempted. A failed handshake does "
    "not establish that a protocol is unsupported.",
    "Post-quantum items are prospective algorithm-family risks, not evidence "
    "of current compromise, exploitability, quantum-safety, or a complete "
    "cryptographic inventory.",
    "Certificate-chain detail depends on TLS runtime support and the chain "
    "presented by the peer.",
]


class AssessmentReportNotFoundError(LookupError):
    pass


class AssessmentReportNotCompleteError(RuntimeError):
    pass


class AssessmentReportService:
    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_for_requester(
        self, assessment_id: UUID, requester_id: UUID
    ) -> AssessmentReportResponse:
        assessment = await self._session.scalar(
            select(AssessmentRun)
            .join(Website, Website.id == AssessmentRun.website_id)
            .where(
                AssessmentRun.id == assessment_id,
                AssessmentRun.requested_by_user_id == requester_id,
                Website.owner_user_id == requester_id,
                Website.verified_at.is_not(None),
            )
        )
        if assessment is None:
            raise AssessmentReportNotFoundError
        if (
            assessment.status != "completed"
            or assessment.completed_at is None
            or assessment.authorization_confirmed_at is None
            or not assessment.authorization_policy_version
        ):
            raise AssessmentReportNotCompleteError

        observations = list(
            (
                await self._session.scalars(
                    select(AssessmentObservation)
                    .where(AssessmentObservation.assessment_id == assessment.id)
                    .order_by(
                        AssessmentObservation.observed_at,
                        AssessmentObservation.id,
                    )
                )
            ).all()
        )
        if not observations:
            raise AssessmentReportNotCompleteError
        cbom = build_cbom(assessment.id, observations)
        findings = list(
            (
                await self._session.scalars(
                    select(AssessmentFinding)
                    .where(AssessmentFinding.assessment_id == assessment.id)
                    .order_by(
                        AssessmentFinding.category,
                        AssessmentFinding.code,
                    )
                )
            ).all()
        )
        finding_ids = [finding.id for finding in findings]
        links = list(
            (
                await self._session.scalars(
                    select(AssessmentFindingEvidence).where(
                        AssessmentFindingEvidence.assessment_id == assessment.id,
                        AssessmentFindingEvidence.finding_id.in_(finding_ids),
                    )
                )
            ).all()
        ) if finding_ids else []
        references = {
            observation.id: evidence_reference_for_observation(observation)
            for observation in observations
        }
        links_by_finding: dict[UUID, list[CBOMEvidenceReference]] = {}
        for link in links:
            reference = references.get(link.observation_id)
            if reference is not None:
                links_by_finding.setdefault(link.finding_id, []).append(reference)
        if any(not links_by_finding.get(finding.id) for finding in findings):
            raise ValueError("Assessment finding has no traceable evidence")

        report_findings = [
            AssessmentReportFinding(
                id=finding.id,
                code=finding.code,
                category=finding.category,
                severity=finding.severity,
                confidence=finding.confidence,
                title=finding.title,
                description=finding.description,
                technical_rationale=finding.rationale,
                recommendation=finding.recommendation,
                created_at=finding.created_at,
                evidence=links_by_finding.get(finding.id, []),
            )
            for finding in findings
        ]
        post_quantum = [
            finding
            for finding in report_findings
            if finding.category == "post_quantum_risk"
        ]
        conventional = [
            finding
            for finding in report_findings
            if finding.category == "conventional_vulnerability"
        ]
        return AssessmentReportResponse(
            summary=AssessmentReportSummary(
                assessment_id=assessment.id,
                status="completed",
                scope="tls",
                created_at=assessment.created_at,
                completed_at=assessment.completed_at,
                observation_count=len(observations),
                component_count=len(cbom.components),
                post_quantum_risk_count=len(post_quantum),
                conventional_finding_count=len(conventional),
            ),
            cbom=cbom,
            post_quantum_risks=post_quantum,
            conventional_findings=conventional,
            evidence_references=list(references.values()),
            recommendations=list(
                dict.fromkeys(
                    finding.recommendation for finding in report_findings
                )
            ),
            scope_limitations=SCOPE_LIMITATIONS,
        )
