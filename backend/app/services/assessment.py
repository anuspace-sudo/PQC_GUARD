import hashlib
from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.assessment import AssessmentRun
from app.models.identity import User
from app.services.audit import record_audit_event
from app.services.ownership.verification import WebsiteOwnershipService

ASSESSMENT_AUTHORIZATION_POLICY_VERSION = "tls-assessment-v1"


class AssessmentNotFoundError(LookupError):
    pass


class AssessmentAuthorizationRequiredError(PermissionError):
    pass


class AssessmentIdempotencyConflictError(RuntimeError):
    pass


class AssessmentService:
    def __init__(self, session: AsyncSession, settings: Settings) -> None:
        self._session = session
        self._settings = settings

    async def create(
        self,
        requester: User,
        website_id: UUID,
        idempotency_key: str,
        authorization_confirmed: bool,
        request_id: str | None,
    ) -> AssessmentRun:
        if authorization_confirmed is not True:
            raise AssessmentAuthorizationRequiredError
        idempotency_key_hash = hashlib.sha256(
            idempotency_key.encode("utf-8")
        ).hexdigest()
        existing = await self._find_by_idempotency_key(
            requester.id, idempotency_key_hash
        )
        if existing is not None:
            if existing.website_id != website_id:
                raise AssessmentIdempotencyConflictError
            return existing

        website = await WebsiteOwnershipService(
            self._session, self._settings
        ).get_verified_website(website_id, requester.id)
        now = datetime.now(timezone.utc)
        assessment = AssessmentRun(
            website_id=website.id,
            requested_by_user_id=requester.id,
            idempotency_key_hash=idempotency_key_hash,
            scope="tls",
            status="queued",
            authorization_confirmed_at=now,
            authorization_policy_version=ASSESSMENT_AUTHORIZATION_POLICY_VERSION,
            cbom_schema_version=1,
        )
        self._session.add(assessment)
        try:
            await self._session.flush()
            record_audit_event(
                self._session,
                event_type="assessment.requested",
                actor_kind="user",
                actor_user_id=requester.id,
                target_user_id=requester.id,
                request_id=request_id,
                event_data={
                    "assessment_id": str(assessment.id),
                    "website_id": str(website.id),
                    "scope": assessment.scope,
                    "authorization_policy_version": (
                        assessment.authorization_policy_version
                    ),
                },
            )
            await self._session.commit()
        except IntegrityError:
            await self._session.rollback()
            existing = await self._find_by_idempotency_key(
                requester.id, idempotency_key_hash
            )
            if existing is None:
                raise
            if existing.website_id != website_id:
                raise AssessmentIdempotencyConflictError
            return existing
        return assessment

    async def list_for_requester(
        self,
        requester_id: UUID,
        *,
        limit: int,
        offset: int,
        website_id: UUID | None = None,
    ) -> list[AssessmentRun]:
        statement = (
            select(AssessmentRun)
            .where(
                AssessmentRun.requested_by_user_id == requester_id,
            )
            .order_by(AssessmentRun.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
        if website_id is not None:
            statement = statement.where(AssessmentRun.website_id == website_id)
        result = await self._session.scalars(statement)
        return list(result.all())

    async def get_for_requester(
        self, assessment_id: UUID, requester_id: UUID
    ) -> AssessmentRun:
        assessment = await self._session.scalar(
            select(AssessmentRun)
            .where(
                AssessmentRun.id == assessment_id,
                AssessmentRun.requested_by_user_id == requester_id,
            )
        )
        if assessment is None:
            raise AssessmentNotFoundError
        return assessment

    async def _find_by_idempotency_key(
        self, requester_id: UUID, idempotency_key_hash: str
    ) -> AssessmentRun | None:
        return await self._session.scalar(
            select(AssessmentRun).where(
                AssessmentRun.requested_by_user_id == requester_id,
                AssessmentRun.idempotency_key_hash == idempotency_key_hash,
            )
        )
