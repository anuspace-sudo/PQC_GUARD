from typing import Annotated, Literal
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Request,
    status,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.current_user import get_current_user
from app.api.dependencies.database import get_db_session
from app.core.config import Settings
from app.models.identity import User
from app.schemas.digital_twin import (
    BenchmarkExecutionCreateRequest,
    BenchmarkExecutionResponse,
    BenchmarkMeasurementResponse,
    BenchmarkProfileResponse,
    DigitalTwinCreateRequest,
    DigitalTwinListItem,
    DigitalTwinResponse,
    PqcBenchmarkComparisonResponse,
    PqcImpactReportResponse,
    PqcMigrationPackageCreateRequest,
    PqcMigrationPackageResponse,
    PqcMigrationRecommendationResponse,
    PqcSimulationCreateRequest,
    PqcSimulationResponse,
)
from app.services.digital_twin.benchmark_service import (
    BenchmarkAuthorizationError,
    BenchmarkComponentMismatchError,
    BenchmarkExecutionNotCancellableError,
    BenchmarkProfileNotFoundError,
    available_benchmark_profiles,
    cancel_benchmark_execution,
    create_benchmark_execution,
    get_benchmark_execution,
    get_component_benchmark_measurements,
    list_benchmark_executions,
    list_digital_twins,
)
from app.services.digital_twin.inputs import (
    MAX_ARCHIVE_BYTES,
    TwinInputValidationError,
    parse_source_archive,
)
from app.services.digital_twin.service import (
    DigitalTwinAlreadyExistsError,
    DigitalTwinNotEligibleError,
    DigitalTwinNotFoundError,
    add_source_archive,
    assert_twin_access,
    create_digital_twin,
    get_digital_twin,
)
from app.services.digital_twin.pqc_simulation_service import (
    ActivePqcSimulationExistsError,
    create_pqc_simulation,
    get_pqc_simulation,
    list_pqc_simulations,
)
from app.services.migration.packages import (
    ConflictingMigrationRecommendationsError,
    MigrationPackageNotReadyError,
    MigrationPackageTooLargeError,
    MigrationRecommendationUnavailableError,
    create_migration_package,
    get_migration_package,
    list_migration_packages,
)
from app.services.rate_limit import RateLimitService

router = APIRouter()


async def _consume_upload_limit(request: Request, user: User) -> None:
    limiter: RateLimitService = request.app.state.rate_limit_service
    settings: Settings = request.app.state.settings
    await limiter.consume(
        "digital-twin-input-user",
        str(user.id),
        settings.assessment_rate_limit,
    )


async def _consume_benchmark_limit(request: Request, user: User) -> None:
    limiter: RateLimitService = request.app.state.rate_limit_service
    settings: Settings = request.app.state.settings
    await limiter.consume(
        "digital-twin-benchmark-user",
        str(user.id),
        settings.assessment_rate_limit,
    )


@router.get(
    "/digital-twins/benchmark-profiles",
    response_model=list[BenchmarkProfileResponse],
)
async def get_benchmark_profiles(
    user: User = Depends(get_current_user),
) -> list[BenchmarkProfileResponse]:
    del user
    return available_benchmark_profiles()


@router.get("/digital-twins", response_model=list[DigitalTwinListItem])
async def get_user_twins(
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[DigitalTwinListItem]:
    return await list_digital_twins(session, user.id)


@router.post(
    "/assessments/{assessment_id}/digital-twin",
    response_model=DigitalTwinResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
async def create_twin(
    assessment_id: UUID,
    payload: DigitalTwinCreateRequest,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> DigitalTwinResponse:
    try:
        twin_id = await create_digital_twin(
            session,
            assessment_id,
            user.id,
            payload.source_authorization_confirmed,
        )
        return await get_digital_twin(session, twin_id, user.id)
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found",
        ) from exc
    except DigitalTwinAlreadyExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A Digital Twin already exists for this assessment",
        ) from exc
    except DigitalTwinNotEligibleError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Assessment is not eligible for Digital Twin creation",
        ) from exc


@router.post(
    "/digital-twins/{twin_id}/inputs",
    response_model=DigitalTwinResponse,
    dependencies=[Depends(require_csrf)],
)
async def add_twin_input(
    twin_id: UUID,
    request: Request,
    filename: Annotated[str, Header(alias="X-Input-Filename")],
    source_input_authorization: Annotated[
        Literal["confirmed"], Header(alias="X-Source-Input-Authorization")
    ],
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> DigitalTwinResponse:
    del source_input_authorization
    try:
        await assert_twin_access(session, twin_id, user.id)
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc
    await session.rollback()

    await _consume_upload_limit(request, user)
    content_type = request.headers.get("content-type", "").split(";", 1)[0].lower()
    if content_type not in {"application/zip", "application/x-zip-compressed"}:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Only ZIP source archives are supported",
        )
    content_length = request.headers.get("content-length")
    if content_length is not None:
        if not content_length.isascii() or not content_length.isdecimal():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length",
            )
        if int(content_length) > MAX_ARCHIVE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Source archive exceeds the allowed size",
            )

    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > MAX_ARCHIVE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="Source archive exceeds the allowed size",
            )
        content.extend(chunk)
    try:
        parsed = parse_source_archive(filename, bytes(content))
    except TwinInputValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Source archive is invalid or contains unsupported input",
        ) from exc

    try:
        await add_source_archive(session, twin_id, user.id, parsed)
        return await get_digital_twin(session, twin_id, user.id)
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc
    except DigitalTwinAlreadyExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This source archive was already added",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}",
    response_model=DigitalTwinResponse,
)
async def get_twin(
    twin_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> DigitalTwinResponse:
    try:
        return await get_digital_twin(session, twin_id, user.id)
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc


@router.post(
    "/digital-twins/{twin_id}/benchmark-executions",
    response_model=BenchmarkExecutionResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_csrf)],
)
async def request_benchmark_execution(
    twin_id: UUID,
    payload: BenchmarkExecutionCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> BenchmarkExecutionResponse:
    await _consume_benchmark_limit(request, user)
    try:
        execution_id = await create_benchmark_execution(
            session,
            twin_id,
            user.id,
            payload.profile_id,
            payload.component_ids,
            payload.execution_authorization_confirmed,
        )
        return await get_benchmark_execution(
            session, twin_id, execution_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc
    except BenchmarkProfileNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Benchmark profile is not supported",
        ) from exc
    except BenchmarkComponentMismatchError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Selected components do not match this benchmark profile",
        ) from exc
    except BenchmarkAuthorizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit execution authorization is required",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/benchmark-executions",
    response_model=list[BenchmarkExecutionResponse],
)
async def get_benchmark_executions(
    twin_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[BenchmarkExecutionResponse]:
    try:
        return await list_benchmark_executions(session, twin_id, user.id)
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/benchmark-executions/{execution_id}",
    response_model=BenchmarkExecutionResponse,
)
async def get_benchmark_execution_status(
    twin_id: UUID,
    execution_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> BenchmarkExecutionResponse:
    try:
        return await get_benchmark_execution(
            session, twin_id, execution_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Benchmark execution not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/benchmark-executions/{execution_id}/results",
    response_model=BenchmarkExecutionResponse,
)
async def get_benchmark_results(
    twin_id: UUID,
    execution_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> BenchmarkExecutionResponse:
    try:
        return await get_benchmark_execution(
            session, twin_id, execution_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Benchmark execution not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/components/{component_id}/benchmark-results",
    response_model=list[BenchmarkMeasurementResponse],
)
async def get_component_benchmark_results(
    twin_id: UUID,
    component_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[BenchmarkMeasurementResponse]:
    try:
        return await get_component_benchmark_measurements(
            session, twin_id, component_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin component not found",
        ) from exc


@router.post(
    "/digital-twins/{twin_id}/benchmark-executions/{execution_id}/cancel",
    response_model=BenchmarkExecutionResponse,
    dependencies=[Depends(require_csrf)],
)
async def cancel_execution(
    twin_id: UUID,
    execution_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> BenchmarkExecutionResponse:
    try:
        await cancel_benchmark_execution(
            session, twin_id, execution_id, user.id
        )
        return await get_benchmark_execution(
            session, twin_id, execution_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Benchmark execution not found",
        ) from exc
    except BenchmarkExecutionNotCancellableError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Benchmark execution can no longer be cancelled",
        ) from exc


@router.post(
    "/digital-twins/{twin_id}/pqc-simulations",
    response_model=PqcSimulationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_csrf)],
)
async def start_pqc_simulation(
    twin_id: UUID,
    payload: PqcSimulationCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> PqcSimulationResponse:
    await _consume_benchmark_limit(request, user)
    try:
        simulation_id = await create_pqc_simulation(
            session,
            twin_id,
            user.id,
            payload.simulation_authorization_confirmed,
        )
        return await get_pqc_simulation(
            session, twin_id, simulation_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc
    except ActivePqcSimulationExistsError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A PQC simulation is already active for this Twin",
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit PQC simulation authorization is required",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/pqc-simulations",
    response_model=list[PqcSimulationResponse],
)
async def get_pqc_simulations(
    twin_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[PqcSimulationResponse]:
    try:
        return await list_pqc_simulations(session, twin_id, user.id)
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/pqc-simulations/{simulation_id}",
    response_model=PqcSimulationResponse,
)
async def get_pqc_simulation_status(
    twin_id: UUID,
    simulation_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> PqcSimulationResponse:
    try:
        return await get_pqc_simulation(
            session, twin_id, simulation_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PQC simulation not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/pqc-simulations/{simulation_id}/comparisons",
    response_model=list[PqcBenchmarkComparisonResponse],
)
async def get_pqc_simulation_comparisons(
    twin_id: UUID,
    simulation_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[PqcBenchmarkComparisonResponse]:
    try:
        result = await get_pqc_simulation(
            session, twin_id, simulation_id, user.id
        )
        return result.comparisons
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PQC simulation not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/pqc-simulations/{simulation_id}/recommendations",
    response_model=list[PqcMigrationRecommendationResponse],
)
async def get_pqc_simulation_recommendations(
    twin_id: UUID,
    simulation_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[PqcMigrationRecommendationResponse]:
    try:
        result = await get_pqc_simulation(
            session, twin_id, simulation_id, user.id
        )
        return result.recommendations
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PQC simulation not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/pqc-simulations/{simulation_id}/impact",
    response_model=PqcImpactReportResponse,
)
async def get_pqc_simulation_impact(
    twin_id: UUID,
    simulation_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> PqcImpactReportResponse:
    try:
        result = await get_pqc_simulation(
            session, twin_id, simulation_id, user.id
        )
        if result.impact_report is None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="PQC simulation impact report is not ready",
            )
        return result.impact_report
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PQC simulation not found",
        ) from exc


@router.post(
    "/digital-twins/{twin_id}/pqc-simulations/{simulation_id}/migration-packages",
    response_model=PqcMigrationPackageResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
async def approve_pqc_migration_package(
    twin_id: UUID,
    simulation_id: UUID,
    payload: PqcMigrationPackageCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> PqcMigrationPackageResponse:
    await _consume_benchmark_limit(request, user)
    try:
        return await create_migration_package(
            session,
            twin_id,
            simulation_id,
            user.id,
            payload.recommendation_ids,
            payload.owner_approval_confirmed,
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PQC simulation not found",
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit owner approval is required",
        ) from exc
    except MigrationPackageNotReadyError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="PQC simulation is not ready for a migration package",
        ) from exc
    except (
        MigrationRecommendationUnavailableError,
        ConflictingMigrationRecommendationsError,
        MigrationPackageTooLargeError,
    ) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Selected recommendations cannot form a safe package",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/pqc-migration-packages",
    response_model=list[PqcMigrationPackageResponse],
)
async def get_pqc_migration_packages(
    twin_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[PqcMigrationPackageResponse]:
    try:
        return await list_migration_packages(session, twin_id, user.id)
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Digital Twin not found",
        ) from exc


@router.get(
    "/digital-twins/{twin_id}/pqc-migration-packages/{package_id}",
    response_model=PqcMigrationPackageResponse,
)
async def get_pqc_migration_package(
    twin_id: UUID,
    package_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> PqcMigrationPackageResponse:
    try:
        return await get_migration_package(
            session, twin_id, package_id, user.id
        )
    except DigitalTwinNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="PQC migration package not found",
        ) from exc
