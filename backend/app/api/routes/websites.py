from datetime import datetime, timezone
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.current_user import get_current_user
from app.api.dependencies.database import get_db_session
from app.core.config import Settings
from app.models.identity import User
from app.models.website import Website, WebsiteVerificationChallenge
from app.schemas.website import (
    WebsiteStatusResponse,
    WebsiteSubmitRequest,
    WebsiteVerificationInstructions,
    WebsiteVerificationResult,
)
from app.services.audit import safe_request_id
from app.services.ownership.dns import (
    DnsResolutionError,
    NonPublicDnsAddressError,
)
from app.services.ownership.urls import WebsiteUrlError, normalize_website_url
from app.services.ownership.verification import (
    TXT_RECORD_LABEL,
    TXT_RECORD_PREFIX,
    WebsiteChallengeEncryptionError,
    WebsiteChallengeExpiredError,
    WebsiteChallengeNotPendingError,
    WebsiteConflictError,
    WebsiteNotFoundError,
    WebsiteOwnershipService,
)
from app.services.rate_limit import RateLimitService

router = APIRouter()


def _challenge_status(
    challenge: WebsiteVerificationChallenge | None,
) -> str | None:
    if challenge is None:
        return None
    if (
        challenge.status == "pending"
        and challenge.expires_at <= datetime.now(timezone.utc)
    ):
        return "expired"
    return challenge.status


def _status_response(
    website: Website,
    challenge: WebsiteVerificationChallenge | None,
    requester_id: UUID,
    ownership_status: str | None = None,
) -> WebsiteStatusResponse:
    is_owner = website.owner_user_id == requester_id
    challenge_status = _challenge_status(challenge)
    if ownership_status is None:
        ownership_status = (
            "verified"
            if is_owner and website.verified_at is not None
            else challenge_status or "pending"
        )
    return WebsiteStatusResponse(
        id=website.id,
        domain=website.domain,
        status=ownership_status,
        challenge_status=challenge_status,
        verification_expires_at=(
            challenge.expires_at if challenge is not None else None
        ),
        attempts=challenge.attempts if challenge is not None else 0,
        verified_at=website.verified_at if is_owner else None,
    )


async def _apply_rate_limits(
    request: Request,
    user: User,
    domain: str,
    action: str,
) -> None:
    rate_limiter: RateLimitService = request.app.state.rate_limit_service
    settings: Settings = request.app.state.settings
    limit = settings.ownership_verification_rate_limit
    await rate_limiter.consume(f"website-{action}-user", str(user.id), limit)
    await rate_limiter.consume(
        f"website-{action}-domain", f"{user.id}:{domain}", limit
    )
    if request.client is not None:
        await rate_limiter.consume(
            f"website-{action}-ip", request.client.host, limit
        )


def _service(
    session: AsyncSession, request: Request
) -> WebsiteOwnershipService:
    return WebsiteOwnershipService(session, request.app.state.settings)


def _raise_http_error(error: Exception) -> None:
    if isinstance(error, WebsiteNotFoundError):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Website not found",
        ) from error
    if isinstance(error, WebsiteConflictError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Website challenge could not be created",
        ) from error
    if isinstance(error, WebsiteChallengeExpiredError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Verification challenge has expired",
        ) from error
    if isinstance(error, WebsiteChallengeNotPendingError):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Verification challenge is no longer pending",
        ) from error
    if isinstance(error, WebsiteChallengeEncryptionError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Verification instructions are unavailable; request a new challenge",
        ) from error
    if isinstance(error, NonPublicDnsAddressError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="Website domain must resolve only to public IP addresses",
        ) from error
    if isinstance(error, DnsResolutionError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="DNS verification is temporarily unavailable",
        ) from error
    if isinstance(error, WebsiteUrlError):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(error),
        ) from error
    raise error


@router.post(
    "",
    response_model=WebsiteStatusResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_csrf)],
)
async def submit_website(
    payload: WebsiteSubmitRequest,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> WebsiteStatusResponse:
    rate_limiter: RateLimitService = request.app.state.rate_limit_service
    settings: Settings = request.app.state.settings
    await rate_limiter.consume(
        "website-challenge-user",
        str(user.id),
        settings.ownership_verification_rate_limit,
    )
    if request.client is not None:
        await rate_limiter.consume(
            "website-challenge-ip",
            request.client.host,
            settings.ownership_verification_rate_limit,
        )
    try:
        website_url = normalize_website_url(payload.url)
        await rate_limiter.consume(
            "website-challenge-domain",
            f"{user.id}:{website_url.domain}",
            settings.ownership_verification_rate_limit,
        )
        website, challenge = await _service(session, request).submit(
            user.id, website_url, safe_request_id(request)
        )
        return _status_response(website, challenge, user.id)
    except (
        DnsResolutionError,
        NonPublicDnsAddressError,
        WebsiteConflictError,
        WebsiteUrlError,
    ) as exc:
        _raise_http_error(exc)
    raise RuntimeError("Website submission failed unexpectedly")


@router.get("", response_model=list[WebsiteStatusResponse])
async def list_websites(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> list[WebsiteStatusResponse]:
    websites = await _service(session, request).list_owned(user.id)
    return [
        _status_response(website, challenge, user.id)
        for website, challenge in websites
    ]


@router.get(
    "/{website_id}/verification-status",
    response_model=WebsiteStatusResponse,
)
async def get_website_verification_status(
    website_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> WebsiteStatusResponse:
    try:
        website, challenge, ownership_status = await _service(
            session, request
        ).get_status(website_id, user.id)
        return _status_response(
            website, challenge, user.id, ownership_status=ownership_status
        )
    except WebsiteNotFoundError as exc:
        _raise_http_error(exc)
    raise RuntimeError("Website status lookup failed unexpectedly")


@router.get(
    "/{website_id}/verification-instructions",
    response_model=WebsiteVerificationInstructions,
)
async def get_verification_instructions(
    website_id: UUID,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> WebsiteVerificationInstructions:
    try:
        website, challenge, token = await _service(
            session, request
        ).get_instructions(
            website_id, user.id, safe_request_id(request)
        )
        response.headers["Cache-Control"] = "no-store"
        return WebsiteVerificationInstructions(
            website_id=website.id,
            domain=website.domain,
            record_name=f"{TXT_RECORD_LABEL}.{website.domain}",
            record_value=f"{TXT_RECORD_PREFIX}{token}",
            expires_at=challenge.expires_at,
        )
    except (
        WebsiteNotFoundError,
        WebsiteChallengeExpiredError,
        WebsiteChallengeNotPendingError,
        WebsiteChallengeEncryptionError,
    ) as exc:
        _raise_http_error(exc)
    raise RuntimeError("Verification instruction lookup failed unexpectedly")


@router.post(
    "/{website_id}/verification-challenge",
    response_model=WebsiteStatusResponse,
    dependencies=[Depends(require_csrf)],
)
async def resend_verification_challenge(
    website_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> WebsiteStatusResponse:
    service = _service(session, request)
    try:
        domain = await service.domain_for_resend(website_id, user.id)
        await _apply_rate_limits(request, user, domain, "challenge")
        website, challenge = await service.resend(
            website_id, user.id, safe_request_id(request)
        )
        return _status_response(website, challenge, user.id)
    except (
        WebsiteNotFoundError,
        WebsiteConflictError,
        DnsResolutionError,
        NonPublicDnsAddressError,
        WebsiteChallengeNotPendingError,
    ) as exc:
        _raise_http_error(exc)
    raise RuntimeError("Verification challenge could not be resent")


@router.post(
    "/{website_id}/verify",
    response_model=WebsiteVerificationResult,
    dependencies=[Depends(require_csrf)],
)
async def verify_website_ownership(
    website_id: UUID,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    user: User = Depends(get_current_user),
) -> WebsiteVerificationResult:
    service = _service(session, request)
    try:
        domain = await service.domain_for_verification(website_id, user.id)
        await _apply_rate_limits(request, user, domain, "verify")
        outcome = await service.verify(
            website_id, user.id, safe_request_id(request)
        )
        return WebsiteVerificationResult(
            website_id=outcome.website.id,
            domain=outcome.website.domain,
            status=(
                "verified"
                if outcome.website.verified_at is not None
                and outcome.website.owner_user_id == user.id
                else outcome.challenge.status
            ),
            challenge_status=_challenge_status(outcome.challenge) or "expired",
            verified=outcome.verified,
            attempts=outcome.challenge.attempts,
            verified_at=(
                outcome.website.verified_at
                if outcome.website.owner_user_id == user.id
                else None
            ),
        )
    except (
        WebsiteNotFoundError,
        WebsiteChallengeNotPendingError,
        DnsResolutionError,
        NonPublicDnsAddressError,
    ) as exc:
        _raise_http_error(exc)
    raise RuntimeError("Website verification failed unexpectedly")
