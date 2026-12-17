import asyncio
import logging
import random
import socket
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID, uuid4

from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.sql.elements import ColumnElement
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.database import create_database_engine
from app.models.assessment import AssessmentObservation, AssessmentRun
from app.models.identity import User
from app.models.website import Website
from app.services.audit import record_audit_event
from app.services.scanning.assessment import (
    AssessmentNotEligibleError,
    TLSAssessmentService,
    TLSScanProvider,
)
from app.services.scanning.dns import (
    DNSAnswerLimitError,
    DNSResolutionError,
    NonPublicDNSAddressError,
    canonicalize_hostname,
)
from app.services.scanning.tls import TLSInspector, TLSScanError, TLSScanTimeoutError
from app.services.vulnerability.generation import (
    generate_findings_for_assessment,
)
from app.workers.config import AssessmentWorkerSettings

logger = logging.getLogger(__name__)


class AssessmentLeaseLostError(RuntimeError):
    pass


@dataclass(frozen=True)
class AssessmentClaim:
    assessment_id: UUID
    worker_id: str
    lease_token: UUID
    attempt_count: int


@dataclass(frozen=True)
class _ClaimContext:
    assessment: AssessmentRun
    website: Website | None
    requester: User | None

    @property
    def authorized(self) -> bool:
        return (
            self.assessment.scope == "tls"
            and self.assessment.authorization_confirmed_at is not None
            and bool(self.assessment.authorization_policy_version)
            and self.website is not None
            and self.website.verified_at is not None
            and self.website.owner_user_id
            == self.assessment.requested_by_user_id
            and self.requester is not None
            and self.requester.status == "active"
        )


def retry_delay_seconds(
    attempt_count: int,
    base_seconds: float,
    max_seconds: float,
    *,
    jitter_value: float | None = None,
) -> float:
    if attempt_count < 1 or base_seconds <= 0 or max_seconds < base_seconds:
        raise ValueError("Invalid assessment retry parameters")
    jitter = random.random() if jitter_value is None else jitter_value
    if not 0 <= jitter <= 1:
        raise ValueError("Retry jitter must be between zero and one")
    exponential = min(max_seconds, base_seconds * (2 ** min(attempt_count - 1, 30)))
    return min(max_seconds, exponential * (1 + jitter * 0.25))


def _failure_details(error: Exception) -> tuple[str, bool]:
    if isinstance(error, NonPublicDNSAddressError):
        return "dns_policy_rejected", False
    if isinstance(error, DNSAnswerLimitError):
        return "dns_answer_limit", False
    if isinstance(error, DNSResolutionError):
        return "dns_resolution_failed", True
    if isinstance(error, TLSScanTimeoutError):
        return "tls_scan_timeout", True
    if isinstance(error, TLSScanError):
        return "tls_scan_failed", True
    if isinstance(error, SQLAlchemyError):
        return "database_error", True
    if isinstance(error, AssessmentNotEligibleError):
        return "assessment_ineligible", False
    return "worker_internal_error", True


class AssessmentWorker:
    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        settings: AssessmentWorkerSettings,
        *,
        inspector: TLSScanProvider | None = None,
        worker_id: str | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        self._inspector = inspector or TLSInspector()
        self._worker_id = worker_id or (
            f"{socket.gethostname()[:64]}:{uuid4().hex}"
        )

    async def claim_next(self) -> AssessmentClaim | None:
        queued_due = and_(
            AssessmentRun.status == "queued",
            AssessmentRun.next_attempt_at <= func.now(),
        )
        lease_expired = and_(
            AssessmentRun.status == "running",
            or_(
                AssessmentRun.lease_expires_at.is_(None),
                AssessmentRun.lease_expires_at <= func.now(),
            ),
        )
        claimable = or_(queued_due, lease_expired)

        async with self._session_factory() as session:
            async with session.begin():
                assessment = await session.scalar(
                    select(AssessmentRun)
                    .where(claimable)
                    .order_by(AssessmentRun.created_at, AssessmentRun.id)
                    .with_for_update(skip_locked=True)
                    .limit(1)
                )
                if assessment is None:
                    return None

                condition = _claimable_row_condition(assessment)
                if assessment.attempt_count >= self._settings.max_attempts:
                    result = await session.execute(
                        update(AssessmentRun)
                        .where(condition)
                        .values(
                            status="failed",
                            worker_id=None,
                            lease_token=None,
                            lease_expires_at=None,
                            failure_code="attempts_exhausted",
                            updated_at=func.now(),
                        )
                    )
                    if result.rowcount != 1:
                        return None
                    record_audit_event(
                        session,
                        event_type="assessment.worker_failed",
                        actor_kind="system",
                        target_user_id=assessment.requested_by_user_id,
                        event_data={
                            "assessment_id": str(assessment.id),
                            "attempt_count": str(assessment.attempt_count),
                            "failure_code": "attempts_exhausted",
                        },
                    )
                    return None

                attempt_count = assessment.attempt_count + 1
                lease_token = uuid4()
                result = await session.execute(
                    update(AssessmentRun)
                    .where(condition)
                    .values(
                        status="running",
                        worker_id=self._worker_id,
                        lease_token=lease_token,
                        lease_expires_at=func.now()
                        + timedelta(seconds=self._settings.lease_duration_seconds),
                        attempt_count=attempt_count,
                        started_at=func.coalesce(
                            AssessmentRun.started_at, func.now()
                        ),
                        failure_code=None,
                        updated_at=func.now(),
                    )
                )
                if result.rowcount != 1:
                    return None
                record_audit_event(
                    session,
                    event_type="assessment.worker_claimed",
                    actor_kind="system",
                    target_user_id=assessment.requested_by_user_id,
                    event_data={
                        "assessment_id": str(assessment.id),
                        "attempt_count": str(attempt_count),
                    },
                )
                return AssessmentClaim(
                    assessment_id=assessment.id,
                    worker_id=self._worker_id,
                    lease_token=lease_token,
                    attempt_count=attempt_count,
                )

    async def heartbeat(self, claim: AssessmentClaim) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                result = await session.execute(
                    update(AssessmentRun)
                    .where(_live_claim_condition(claim))
                    .values(
                        lease_expires_at=func.now()
                        + timedelta(seconds=self._settings.lease_duration_seconds),
                        updated_at=func.now(),
                    )
                )
                if result.rowcount != 1:
                    raise AssessmentLeaseLostError

    async def run_once(self) -> bool:
        claim = await self.claim_next()
        if claim is None:
            return False

        try:
            observations = await self._scan_with_heartbeats(claim)
            await self._complete_claim(claim, observations)
        except asyncio.CancelledError:
            raise
        except AssessmentLeaseLostError:
            logger.info(
                "Assessment scan result discarded after lease loss",
                extra={
                    "assessment_id": str(claim.assessment_id),
                    "attempt_count": claim.attempt_count,
                },
            )
        except Exception as error:
            failure_code, _ = _failure_details(error)
            logger.warning(
                "Assessment attempt ended with failure code %s",
                failure_code,
                extra={
                    "assessment_id": str(claim.assessment_id),
                    "attempt_count": claim.attempt_count,
                },
            )
            await self._record_failure(claim, error)
        return True

    async def run_forever(self, stop_event: asyncio.Event | None = None) -> None:
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            try:
                claimed = await self.run_once()
            except asyncio.CancelledError:
                raise
            except Exception as error:
                logger.error(
                    "Assessment worker iteration failed with %s",
                    type(error).__name__,
                )
                claimed = False
            if not claimed:
                try:
                    await asyncio.wait_for(
                        stop.wait(),
                        timeout=self._settings.poll_interval_seconds,
                    )
                except asyncio.TimeoutError:
                    pass

    async def _scan_with_heartbeats(
        self, claim: AssessmentClaim
    ) -> list[AssessmentObservation]:
        async with self._session_factory() as session:
            scan_task = asyncio.create_task(
                TLSAssessmentService(
                    session,
                    self._inspector,
                ).scan_claimed_assessment(claim.assessment_id, claim.lease_token)
            )
            try:
                while True:
                    done, _ = await asyncio.wait(
                        {scan_task},
                        timeout=self._settings.heartbeat_interval_seconds,
                    )
                    if scan_task in done:
                        return scan_task.result()
                    await self.heartbeat(claim)
            finally:
                if not scan_task.done():
                    scan_task.cancel()
                    await asyncio.gather(scan_task, return_exceptions=True)

    async def _complete_claim(
        self,
        claim: AssessmentClaim,
        observations: list[AssessmentObservation],
    ) -> None:
        if not observations:
            raise TLSScanError("TLS scanner returned no observations")
        async with self._session_factory() as session:
            async with session.begin():
                context = await self._lock_claim_context(session, claim)
                if context is None:
                    raise AssessmentLeaseLostError
                website = context.website
                if not context.authorized or website is None:
                    await self._set_terminal_failure(
                        session,
                        claim,
                        context.assessment.requested_by_user_id,
                        "authorization_revoked",
                    )
                    return

                try:
                    current_hostname = canonicalize_hostname(website.domain)
                except ValueError:
                    await self._set_terminal_failure(
                        session,
                        claim,
                        context.assessment.requested_by_user_id,
                        "target_invalid",
                    )
                    return
                if any(
                    observation.assessment_id != claim.assessment_id
                    or observation.evidence.get("target_hostname")
                    != current_hostname
                    for observation in observations
                ):
                    await self._set_terminal_failure(
                        session,
                        claim,
                        context.assessment.requested_by_user_id,
                        "target_changed",
                    )
                    return

                session.add_all(observations)
                await session.flush()
                findings = await generate_findings_for_assessment(
                    session, claim.assessment_id
                )
                result = await session.execute(
                    update(AssessmentRun)
                    .where(_live_claim_condition(claim))
                    .values(
                        status="completed",
                        completed_at=func.now(),
                        worker_id=None,
                        lease_token=None,
                        lease_expires_at=None,
                        failure_code=None,
                        updated_at=func.now(),
                    )
                )
                if result.rowcount != 1:
                    raise AssessmentLeaseLostError
                record_audit_event(
                    session,
                    event_type="assessment.completed",
                    actor_kind="system",
                    target_user_id=context.assessment.requested_by_user_id,
                    event_data={
                        "assessment_id": str(claim.assessment_id),
                        "observation_count": str(len(observations)),
                        "finding_count": str(len(findings)),
                    },
                )

    async def _record_failure(
        self, claim: AssessmentClaim, error: Exception
    ) -> None:
        failure_code, retryable = _failure_details(error)
        async with self._session_factory() as session:
            async with session.begin():
                context = await self._lock_claim_context(session, claim)
                if context is None:
                    return
                if not context.authorized:
                    await self._set_terminal_failure(
                        session,
                        claim,
                        context.assessment.requested_by_user_id,
                        "authorization_revoked",
                    )
                    return

                terminal_failure_code = (
                    "attempts_exhausted"
                    if retryable
                    and claim.attempt_count >= self._settings.max_attempts
                    else failure_code
                )
                if (
                    retryable
                    and claim.attempt_count < self._settings.max_attempts
                ):
                    delay = retry_delay_seconds(
                        claim.attempt_count,
                        self._settings.retry_base_seconds,
                        self._settings.retry_max_seconds,
                    )
                    result = await session.execute(
                        update(AssessmentRun)
                        .where(_live_claim_condition(claim))
                        .values(
                            status="queued",
                            next_attempt_at=func.now()
                            + timedelta(seconds=delay),
                            worker_id=None,
                            lease_token=None,
                            lease_expires_at=None,
                            failure_code=failure_code,
                            updated_at=func.now(),
                        )
                    )
                    event_type = "assessment.retry_scheduled"
                else:
                    result = await session.execute(
                        update(AssessmentRun)
                        .where(_live_claim_condition(claim))
                        .values(
                            status="failed",
                            worker_id=None,
                            lease_token=None,
                            lease_expires_at=None,
                            failure_code=terminal_failure_code,
                            updated_at=func.now(),
                        )
                    )
                    event_type = "assessment.worker_failed"
                if result.rowcount != 1:
                    raise AssessmentLeaseLostError
                record_audit_event(
                    session,
                    event_type=event_type,
                    actor_kind="system",
                    target_user_id=context.assessment.requested_by_user_id,
                    event_data={
                        "assessment_id": str(claim.assessment_id),
                        "attempt_count": str(claim.attempt_count),
                        "failure_code": terminal_failure_code,
                    },
                )

    async def _set_terminal_failure(
        self,
        session: AsyncSession,
        claim: AssessmentClaim,
        requester_id: UUID,
        failure_code: str,
    ) -> None:
        result = await session.execute(
            update(AssessmentRun)
            .where(_live_claim_condition(claim))
            .values(
                status="failed",
                worker_id=None,
                lease_token=None,
                lease_expires_at=None,
                failure_code=failure_code,
                updated_at=func.now(),
            )
        )
        if result.rowcount != 1:
            raise AssessmentLeaseLostError
        record_audit_event(
            session,
            event_type="assessment.worker_failed",
            actor_kind="system",
            target_user_id=requester_id,
            event_data={
                "assessment_id": str(claim.assessment_id),
                "attempt_count": str(claim.attempt_count),
                "failure_code": failure_code,
            },
        )

    async def _lock_claim_context(
        self, session: AsyncSession, claim: AssessmentClaim
    ) -> _ClaimContext | None:
        assessment = await session.scalar(
            select(AssessmentRun)
            .where(_live_claim_condition(claim))
            .with_for_update()
        )
        if assessment is None:
            return None
        website = await session.scalar(
            select(Website)
            .where(Website.id == assessment.website_id)
            .with_for_update()
        )
        requester = await session.scalar(
            select(User)
            .where(User.id == assessment.requested_by_user_id)
            .with_for_update()
        )
        return _ClaimContext(assessment, website, requester)


def _live_claim_condition(claim: AssessmentClaim) -> ColumnElement[bool]:
    return and_(
        AssessmentRun.id == claim.assessment_id,
        AssessmentRun.status == "running",
        AssessmentRun.worker_id == claim.worker_id,
        AssessmentRun.lease_token == claim.lease_token,
        AssessmentRun.attempt_count == claim.attempt_count,
        AssessmentRun.lease_expires_at > func.now(),
    )


def _claimable_row_condition(
    assessment: AssessmentRun,
) -> ColumnElement[bool]:
    conditions = [
        AssessmentRun.id == assessment.id,
        AssessmentRun.status == assessment.status,
        AssessmentRun.attempt_count == assessment.attempt_count,
    ]
    if assessment.status == "queued":
        conditions.append(AssessmentRun.next_attempt_at <= func.now())
    else:
        if assessment.lease_token is None:
            conditions.append(AssessmentRun.lease_token.is_(None))
        else:
            conditions.append(AssessmentRun.lease_token == assessment.lease_token)
        conditions.append(
            or_(
                AssessmentRun.lease_expires_at.is_(None),
                AssessmentRun.lease_expires_at <= func.now(),
            )
        )
    return and_(*conditions)


async def _run_worker() -> None:
    settings = AssessmentWorkerSettings()
    engine = create_database_engine(settings)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    worker_id = f"{socket.gethostname()[:64]}:{uuid4().hex}"
    worker = AssessmentWorker(session_factory, settings, worker_id=worker_id)
    logger.info("Starting assessment worker %s", worker_id)
    try:
        await worker.run_forever()
    finally:
        await engine.dispose()


if __name__ == "__main__":
    asyncio.run(_run_worker())
