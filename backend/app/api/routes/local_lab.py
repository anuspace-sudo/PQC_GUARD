from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.current_user import get_current_administrator
from app.api.dependencies.database import get_db_session
from app.core.config import Settings
from app.models.identity import User
from app.models.local_lab import LocalLabAssessment, LocalLabTarget
from app.schemas.local_lab import (
    LocalLabAssessmentCreateRequest,
    LocalLabAssessmentResponse,
    LocalLabTargetCreateRequest,
    LocalLabTargetResponse,
)
from app.services.audit import safe_request_id
from app.services.local_lab import (
    LocalLabAssessmentService,
    LocalLabAuthorizationRequiredError,
    LocalLabTargetConflictError,
    LocalLabTargetNotFoundError,
)
from app.services.rate_limit import RateLimitService

router = APIRouter()


def _service(
    session: AsyncSession, request: Request
) -> LocalLabAssessmentService:
    return LocalLabAssessmentService(session, request.app.state.settings)


def _target_response(target: LocalLabTarget) -> LocalLabTargetResponse:
    return LocalLabTargetResponse.model_validate(target)


def _assessment_response(
    assessment: LocalLabAssessment,
) -> LocalLabAssessmentResponse:
    return LocalLabAssessmentResponse.model_validate(assessment)


@router.get("/targets", response_model=list[LocalLabTargetResponse])
async def list_targets(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    administrator: User = Depends(get_current_administrator),
) -> list[LocalLabTargetResponse]:
    targets = await _service(session, request).list_targets(administrator.id)
    return [_target_response(target) for target in targets]


@router.post(
    "/targets",
    response_model=LocalLabTargetResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
async def register_target(
    payload: LocalLabTargetCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    administrator: User = Depends(get_current_administrator),
) -> LocalLabTargetResponse:
    rate_limiter: RateLimitService = request.app.state.rate_limit_service
    settings: Settings = request.app.state.settings
    await rate_limiter.consume(
        "local-lab-target-user",
        str(administrator.id),
        settings.local_lab_assessment_rate_limit,
    )
    try:
        target = await _service(session, request).register_target(
            administrator,
            payload.target_type,
            payload.authorization_confirmed,
            safe_request_id(request),
        )
    except LocalLabAuthorizationRequiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit local lab authorization is required",
        ) from exc
    except LocalLabTargetConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This local lab target is already registered",
        ) from exc
    return _target_response(target)


@router.post(
    "/targets/{target_id}/assessments",
    response_model=LocalLabAssessmentResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
async def create_assessment(
    target_id: UUID,
    payload: LocalLabAssessmentCreateRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    administrator: User = Depends(get_current_administrator),
) -> LocalLabAssessmentResponse:
    rate_limiter: RateLimitService = request.app.state.rate_limit_service
    settings: Settings = request.app.state.settings
    limit = settings.local_lab_assessment_rate_limit
    await rate_limiter.consume(
        "local-lab-assessment-user", str(administrator.id), limit
    )
    if request.client is not None:
        await rate_limiter.consume(
            "local-lab-assessment-ip", request.client.host, limit
        )
    try:
        assessment = await _service(session, request).create_assessment(
            administrator,
            target_id,
            payload.authorization_confirmed,
            safe_request_id(request),
        )
    except LocalLabAuthorizationRequiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit local lab authorization is required",
        ) from exc
    except LocalLabTargetNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Local lab target not found",
        ) from exc
    return _assessment_response(assessment)


@router.get("/assessments", response_model=list[LocalLabAssessmentResponse])
async def list_assessments(
    request: Request,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
    session: AsyncSession = Depends(get_db_session),
    administrator: User = Depends(get_current_administrator),
) -> list[LocalLabAssessmentResponse]:
    assessments = await _service(session, request).list_assessments(
        administrator.id,
        limit=limit,
        offset=offset,
    )
    return [_assessment_response(assessment) for assessment in assessments]


@router.get(
    "/assessments/{assessment_id}",
    response_model=LocalLabAssessmentResponse,
)
async def get_assessment(
    assessment_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    administrator: User = Depends(get_current_administrator),
) -> LocalLabAssessmentResponse:
    try:
        assessment = await _service(session, request).get_assessment(
            administrator.id,
            assessment_id,
        )
    except LocalLabTargetNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Local lab assessment not found",
        ) from exc
    return _assessment_response(assessment)
