from typing import Annotated
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    status,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.current_user import get_current_user
from app.api.dependencies.database import get_db_session
from app.core.config import Settings
from app.models.assessment import AssessmentRun
from app.models.identity import User
from app.schemas.assessment import (
    AssessmentCreateRequest,
    AssessmentStatusResponse,
)
from app.schemas.report import AssessmentReportResponse
from app.services.assessment import (
    AssessmentAuthorizationRequiredError,
    AssessmentIdempotencyConflictError,
    AssessmentNotFoundError,
    AssessmentService,
)
from app.services.audit import safe_request_id
from app.services.ownership.verification import (
    WebsiteNotFoundError,
    WebsiteNotVerifiedError,
)
from app.services.rate_limit import RateLimitService
from app.services.reporting.assessment_report import (
    AssessmentReportNotCompleteError,
    AssessmentReportNotFoundError,
    AssessmentReportService,
)

router = APIRouter()


def _service(session: AsyncSession, request: Request) -> AssessmentService:
    return AssessmentService(session, request.app.state.settings)


def _response(assessment: AssessmentRun) -> AssessmentStatusResponse:
    return AssessmentStatusResponse.model_validate(assessment)


@router.post(
    "",
    response_model=AssessmentStatusResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_csrf)],
)
async def create_assessment(
    payload: AssessmentCreateRequest,
    request: Request,
    idempotency_key: Annotated[
        str,
        Header(
            min_length=8,
            max_length=128,
            pattern=r"^[A-Za-z0-9._:-]+$",
        ),
    ],
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> AssessmentStatusResponse:
    rate_limiter: RateLimitService = request.app.state.rate_limit_service
    settings: Settings = request.app.state.settings
    limit = settings.assessment_rate_limit
    await rate_limiter.consume("assessment-create-user", str(user.id), limit)
    if request.client is not None:
        await rate_limiter.consume(
            "assessment-create-ip", request.client.host, limit
        )
    await rate_limiter.consume(
        "assessment-create-website",
        f"{user.id}:{payload.website_id}",
        limit,
    )

    try:
        assessment = await _service(session, request).create(
            user,
            payload.website_id,
            idempotency_key,
            payload.authorization_confirmed,
            safe_request_id(request),
        )
    except AssessmentIdempotencyConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Idempotency key was already used for another website",
        ) from exc
    except AssessmentAuthorizationRequiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Explicit assessment authorization is required",
        ) from exc
    except (WebsiteNotFoundError, WebsiteNotVerifiedError) as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Verified website not found",
        ) from exc
    return _response(assessment)


@router.get("", response_model=list[AssessmentStatusResponse])
async def list_assessments(
    request: Request,
    website_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[AssessmentStatusResponse]:
    assessments = await _service(session, request).list_for_requester(
        user.id,
        limit=limit,
        offset=offset,
        website_id=website_id,
    )
    return [_response(assessment) for assessment in assessments]


@router.get("/{assessment_id}", response_model=AssessmentStatusResponse)
async def get_assessment(
    assessment_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> AssessmentStatusResponse:
    try:
        assessment = await _service(session, request).get_for_requester(
            assessment_id, user.id
        )
    except AssessmentNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found",
        ) from exc
    return _response(assessment)


@router.get(
    "/{assessment_id}/report",
    response_model=AssessmentReportResponse,
)
async def get_assessment_report(
    assessment_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> AssessmentReportResponse:
    try:
        return await AssessmentReportService(session).get_for_requester(
            assessment_id, user.id
        )
    except AssessmentReportNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Assessment not found",
        ) from exc
    except AssessmentReportNotCompleteError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Assessment report is not available until completion",
        ) from exc
