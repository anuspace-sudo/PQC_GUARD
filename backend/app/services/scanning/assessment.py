from typing import Protocol
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import AssessmentObservation, AssessmentRun
from app.models.identity import User
from app.models.website import Website
from app.services.scanning.dns import canonicalize_hostname
from app.services.scanning.observations import build_tls_observations
from app.services.scanning.tls import (
    TLSProbeResult,
    TLSInspector,
    TLSScanError,
)


class AssessmentNotEligibleError(PermissionError):
    pass


class TLSScanProvider(Protocol):
    async def scan(self, hostname: str) -> tuple[TLSProbeResult, ...]: ...


class TLSAssessmentService:
    def __init__(
        self,
        session: AsyncSession,
        inspector: TLSScanProvider | None = None,
    ) -> None:
        self._session = session
        self._inspector = inspector or TLSInspector()

    async def scan_claimed_assessment(
        self, assessment_id: UUID, lease_token: UUID
    ) -> list[AssessmentObservation]:
        row = (
            await self._session.execute(
                select(AssessmentRun, Website, User)
                .join(Website, Website.id == AssessmentRun.website_id)
                .join(User, User.id == AssessmentRun.requested_by_user_id)
                .where(
                    AssessmentRun.id == assessment_id,
                    AssessmentRun.status == "running",
                    AssessmentRun.lease_token == lease_token,
                    AssessmentRun.lease_expires_at > func.now(),
                )
            )
        ).one_or_none()
        if row is None:
            await self._session.rollback()
            raise AssessmentNotEligibleError(
                "Assessment lease is unavailable for scanning"
            )

        assessment, website, requester = row
        if (
            assessment.status not in {"queued", "running"}
            or assessment.scope != "tls"
            or assessment.authorization_confirmed_at is None
            or not assessment.authorization_policy_version
            or website.verified_at is None
            or website.owner_user_id != assessment.requested_by_user_id
            or requester.status != "active"
        ):
            await self._session.rollback()
            raise AssessmentNotEligibleError("Assessment is not eligible for scanning")

        try:
            target_hostname = canonicalize_hostname(website.domain)
        except ValueError as exc:
            await self._session.rollback()
            raise AssessmentNotEligibleError(
                "Assessment is not eligible for scanning"
            ) from exc
        await self._session.rollback()

        probes = await self._inspector.scan(target_hostname)
        if not probes:
            raise TLSScanError("TLS scanner returned no probe results")
        return build_tls_observations(assessment_id, target_hostname, probes)
