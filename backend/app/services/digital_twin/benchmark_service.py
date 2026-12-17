from datetime import datetime, timezone
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import AssessmentRun
from app.models.digital_twin import (
    DigitalTwin,
    DigitalTwinBenchmarkExecution,
    DigitalTwinBenchmarkMeasurement,
    DigitalTwinComponent,
)
from app.models.identity import User
from app.models.website import Website
from app.schemas.digital_twin import (
    BenchmarkExecutionResponse,
    BenchmarkMeasurementResponse,
    BenchmarkProfileResponse,
    DigitalTwinListItem,
)
from app.services.audit import record_audit_event
from app.services.digital_twin.benchmark_profiles import (
    BENCHMARK_PROFILE_VERSION,
    ALL_BENCHMARK_PROFILES,
    get_benchmark_profile,
    component_matches_profile,
)
from app.services.digital_twin.service import DigitalTwinNotFoundError


class BenchmarkProfileNotFoundError(LookupError):
    pass


class BenchmarkComponentMismatchError(ValueError):
    pass


class BenchmarkExecutionNotCancellableError(RuntimeError):
    pass


class BenchmarkAuthorizationError(PermissionError):
    pass


def available_benchmark_profiles() -> list[BenchmarkProfileResponse]:
    return [
        BenchmarkProfileResponse.model_validate(profile.as_dict())
        for profile in ALL_BENCHMARK_PROFILES.values()
    ]


async def _authorized_twin(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
    *,
    lock: bool = False,
) -> DigitalTwin | None:
    statement = (
        select(DigitalTwin)
        .join(AssessmentRun, AssessmentRun.id == DigitalTwin.assessment_id)
        .join(Website, Website.id == AssessmentRun.website_id)
        .join(User, User.id == AssessmentRun.requested_by_user_id)
        .where(
            DigitalTwin.id == twin_id,
            DigitalTwin.created_by_user_id == requester_id,
            AssessmentRun.requested_by_user_id == requester_id,
            AssessmentRun.scope == "tls",
            AssessmentRun.status == "completed",
            AssessmentRun.completed_at.is_not(None),
            AssessmentRun.authorization_confirmed_at.is_not(None),
            AssessmentRun.authorization_policy_version != "",
            Website.owner_user_id == requester_id,
            Website.verified_at.is_not(None),
            User.status == "active",
        )
    )
    if lock:
        statement = statement.with_for_update()
    return await session.scalar(statement)


async def list_digital_twins(
    session: AsyncSession,
    requester_id: UUID,
) -> list[DigitalTwinListItem]:
    twins = list(
        (
            await session.scalars(
                select(DigitalTwin)
                .join(AssessmentRun, AssessmentRun.id == DigitalTwin.assessment_id)
                .join(Website, Website.id == AssessmentRun.website_id)
                .join(User, User.id == AssessmentRun.requested_by_user_id)
                .where(
                    DigitalTwin.created_by_user_id == requester_id,
                    AssessmentRun.requested_by_user_id == requester_id,
                    AssessmentRun.scope == "tls",
                    AssessmentRun.status == "completed",
                    AssessmentRun.completed_at.is_not(None),
                    AssessmentRun.authorization_confirmed_at.is_not(None),
                    AssessmentRun.authorization_policy_version != "",
                    Website.owner_user_id == requester_id,
                    Website.verified_at.is_not(None),
                    User.status == "active",
                )
                .order_by(DigitalTwin.created_at.desc(), DigitalTwin.id)
            )
        ).all()
    )
    if not twins:
        return []
    counts = dict(
        (
            await session.execute(
                select(
                    DigitalTwinComponent.twin_id,
                    func.count(DigitalTwinComponent.id),
                )
                .where(
                    DigitalTwinComponent.twin_id.in_([twin.id for twin in twins])
                )
                .group_by(DigitalTwinComponent.twin_id)
            )
        ).all()
    )
    return [
        DigitalTwinListItem(
            id=twin.id,
            assessment_id=twin.assessment_id,
            status=twin.status,
            version=twin.version,
            component_count=counts.get(twin.id, 0),
            created_at=twin.created_at,
        )
        for twin in twins
    ]


async def create_benchmark_execution(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
    profile_id: str,
    component_ids: list[UUID],
    execution_authorization_confirmed: bool,
) -> UUID:
    if execution_authorization_confirmed is not True:
        raise BenchmarkAuthorizationError
    profile = get_benchmark_profile(profile_id)
    if profile is None:
        raise BenchmarkProfileNotFoundError

    twin = await _authorized_twin(session, twin_id, requester_id, lock=True)
    if twin is None:
        raise DigitalTwinNotFoundError

    components: list[DigitalTwinComponent] = []
    if component_ids:
        components = list(
            (
                await session.scalars(
                    select(DigitalTwinComponent).where(
                        DigitalTwinComponent.twin_id == twin.id,
                        DigitalTwinComponent.id.in_(component_ids),
                    )
                )
            ).all()
        )
        if len(components) != len(component_ids):
            raise DigitalTwinNotFoundError
        for component in components:
            if not component_matches_profile(
                profile,
                (
                    component.algorithm,
                    component.algorithm_family,
                    component.cryptographic_role,
                    component.public_key_algorithm,
                    component.signature_algorithm,
                ),
            ):
                raise BenchmarkComponentMismatchError

    execution_id = uuid4()
    execution = DigitalTwinBenchmarkExecution(
        id=execution_id,
        twin_id=twin.id,
        requested_by_user_id=requester_id,
        profile_id=profile.id,
        profile_version=BENCHMARK_PROFILE_VERSION,
        status="queued",
        execution_authorized_at=datetime.now(timezone.utc),
        parameters={
            **profile.parameters,
            "warmup_iterations": profile.warmup_iterations,
            "samples_per_repetition": profile.samples_per_repetition,
            "repetitions": profile.repetitions,
            "component_ids": [str(component_id) for component_id in component_ids],
        },
    )
    session.add(execution)
    await session.flush()
    record_audit_event(
        session,
        event_type="digital_twin.benchmark_requested",
        actor_kind="user",
        actor_user_id=requester_id,
        target_user_id=requester_id,
        event_data={
            "execution_id": str(execution.id),
            "twin_id": str(twin.id),
            "profile_id": profile.id,
            "component_count": str(len(component_ids)),
        },
    )
    await session.commit()
    return execution_id


async def get_benchmark_execution(
    session: AsyncSession,
    twin_id: UUID,
    execution_id: UUID,
    requester_id: UUID,
) -> BenchmarkExecutionResponse:
    twin = await _authorized_twin(session, twin_id, requester_id)
    if twin is None:
        raise DigitalTwinNotFoundError
    execution = await session.scalar(
        select(DigitalTwinBenchmarkExecution).where(
            DigitalTwinBenchmarkExecution.id == execution_id,
            DigitalTwinBenchmarkExecution.twin_id == twin_id,
            DigitalTwinBenchmarkExecution.requested_by_user_id == requester_id,
        )
    )
    if execution is None:
        raise DigitalTwinNotFoundError
    measurements = list(
        (
            await session.scalars(
                select(DigitalTwinBenchmarkMeasurement)
                .where(
                    DigitalTwinBenchmarkMeasurement.execution_id == execution.id,
                    DigitalTwinBenchmarkMeasurement.twin_id == twin.id,
                )
                .order_by(DigitalTwinBenchmarkMeasurement.operation_key)
            )
        ).all()
    )
    return BenchmarkExecutionResponse(
        id=execution.id,
        twin_id=execution.twin_id,
        profile_id=execution.profile_id,
        profile_version=execution.profile_version,
        status=execution.status,
        parameters=execution.parameters,
        environment=execution.environment,
        runner_image_digest=execution.runner_image_digest,
        attempt_count=execution.attempt_count,
        failure_code=execution.failure_code,
        created_at=execution.created_at,
        started_at=execution.started_at,
        completed_at=execution.completed_at,
        measurements=[
            BenchmarkMeasurementResponse.model_validate(measurement)
            for measurement in measurements
        ],
    )


async def get_component_benchmark_measurements(
    session: AsyncSession,
    twin_id: UUID,
    component_id: UUID,
    requester_id: UUID,
) -> list[BenchmarkMeasurementResponse]:
    twin = await _authorized_twin(session, twin_id, requester_id)
    if twin is None:
        raise DigitalTwinNotFoundError
    component_exists = await session.scalar(
        select(DigitalTwinComponent.id).where(
            DigitalTwinComponent.twin_id == twin.id,
            DigitalTwinComponent.id == component_id,
        )
    )
    if component_exists is None:
        raise DigitalTwinNotFoundError
    measurements = list(
        (
            await session.scalars(
                select(DigitalTwinBenchmarkMeasurement)
                .join(
                    DigitalTwinBenchmarkExecution,
                    DigitalTwinBenchmarkExecution.id
                    == DigitalTwinBenchmarkMeasurement.execution_id,
                )
                .where(
                    DigitalTwinBenchmarkMeasurement.twin_id == twin.id,
                    DigitalTwinBenchmarkMeasurement.component_id == component_id,
                    DigitalTwinBenchmarkExecution.status == "completed",
                )
                .order_by(DigitalTwinBenchmarkMeasurement.created_at.desc())
            )
        ).all()
    )
    return [
        BenchmarkMeasurementResponse.model_validate(measurement)
        for measurement in measurements
    ]


async def list_benchmark_executions(
    session: AsyncSession,
    twin_id: UUID,
    requester_id: UUID,
) -> list[BenchmarkExecutionResponse]:
    twin = await _authorized_twin(session, twin_id, requester_id)
    if twin is None:
        raise DigitalTwinNotFoundError
    ids = list(
        (
            await session.scalars(
                select(DigitalTwinBenchmarkExecution.id)
                .where(
                    DigitalTwinBenchmarkExecution.twin_id == twin.id,
                    DigitalTwinBenchmarkExecution.requested_by_user_id
                    == requester_id,
                )
                .order_by(DigitalTwinBenchmarkExecution.created_at.desc())
            )
        ).all()
    )
    return [
        await get_benchmark_execution(session, twin_id, execution_id, requester_id)
        for execution_id in ids
    ]


async def cancel_benchmark_execution(
    session: AsyncSession,
    twin_id: UUID,
    execution_id: UUID,
    requester_id: UUID,
) -> None:
    twin = await _authorized_twin(session, twin_id, requester_id, lock=True)
    if twin is None:
        raise DigitalTwinNotFoundError
    execution = await session.scalar(
        select(DigitalTwinBenchmarkExecution)
        .where(
            DigitalTwinBenchmarkExecution.id == execution_id,
            DigitalTwinBenchmarkExecution.twin_id == twin.id,
            DigitalTwinBenchmarkExecution.requested_by_user_id == requester_id,
        )
        .with_for_update()
    )
    if execution is None:
        raise DigitalTwinNotFoundError
    if execution.status == "queued":
        execution.status = "cancelled"
        execution.completed_at = datetime.now(timezone.utc)
    elif execution.status == "running":
        execution.status = "cancelling"
    elif execution.status != "cancelling":
        raise BenchmarkExecutionNotCancellableError
    record_audit_event(
        session,
        event_type="digital_twin.benchmark_cancel_requested",
        actor_kind="user",
        actor_user_id=requester_id,
        target_user_id=requester_id,
        event_data={
            "execution_id": str(execution.id),
            "twin_id": str(twin.id),
        },
    )
    await session.commit()
