from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.current_user import get_current_user
from app.api.dependencies.database import get_db_session
from app.core.config import Settings
from app.models.identity import User
from app.schemas.auth import (
    CsrfResponse,
    LoginRequest,
    RegisterRequest,
    RegistrationResponse,
    UserResponse,
)
from app.security.csrf import create_csrf_token
from app.security.tokens import create_access_token
from app.services.audit import safe_request_id
from app.services.auth import AuthenticationService, load_user_role, normalize_email
from app.services.rate_limit import RateLimitService

router = APIRouter()


def _client_address(request: Request) -> str:
    client = request.client
    return client.host if client is not None else "unknown"


async def _apply_rate_limits(
    request: Request,
    *,
    category: str,
    email: str,
    limit: int,
) -> None:
    rate_limiter: RateLimitService = request.app.state.rate_limit_service
    await rate_limiter.consume(f"{category}-ip", _client_address(request), limit)
    await rate_limiter.consume(f"{category}-email", normalize_email(email), limit)


def _set_access_cookie(
    response: Response, token: str, expires_at: datetime, settings: Settings
) -> None:
    response.set_cookie(
        key=settings.auth_cookie_name,
        value=token,
        max_age=settings.access_token_ttl_seconds,
        expires=expires_at,
        httponly=True,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )


@router.get("/csrf", response_model=CsrfResponse)
async def issue_csrf_token(request: Request, response: Response) -> CsrfResponse:
    settings: Settings = request.app.state.settings
    token = create_csrf_token(settings.csrf_signing_secret)
    response.headers["Cache-Control"] = "no-store"
    response.set_cookie(
        key="pqc_csrf",
        value=token,
        max_age=3600,
        httponly=False,
        secure=settings.secure_cookies,
        samesite="lax",
        path="/",
    )
    return CsrfResponse(csrf_token=token)


@router.post(
    "/register",
    response_model=RegistrationResponse,
    status_code=status.HTTP_202_ACCEPTED,
    dependencies=[Depends(require_csrf)],
)
async def register(
    request: Request,
    payload: RegisterRequest,
    session: AsyncSession = Depends(get_db_session),
) -> RegistrationResponse:
    settings: Settings = request.app.state.settings
    await _apply_rate_limits(
        request,
        category="registration",
        email=str(payload.email),
        limit=settings.registration_rate_limit,
    )
    await AuthenticationService().register(
        session,
        str(payload.email),
        payload.password,
        safe_request_id(request),
    )
    return RegistrationResponse(
        detail="If eligible, the account request will be processed."
    )


@router.post(
    "/login",
    response_model=UserResponse,
    dependencies=[Depends(require_csrf)],
)
async def login(
    request: Request,
    response: Response,
    payload: LoginRequest,
    session: AsyncSession = Depends(get_db_session),
) -> UserResponse:
    settings: Settings = request.app.state.settings
    await _apply_rate_limits(
        request,
        category="login",
        email=str(payload.email),
        limit=settings.login_rate_limit,
    )
    user = await AuthenticationService().authenticate(
        session,
        str(payload.email),
        payload.password,
        safe_request_id(request),
    )
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email or password is invalid.",
        )

    token, expires_at = create_access_token(user.id, settings)
    _set_access_cookie(response, token, expires_at, settings)
    return UserResponse(
        id=user.id,
        email=user.email,
        role=await load_user_role(session, user),
        status=user.status,
    )


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_csrf)],
)
async def logout(request: Request, response: Response) -> Response:
    settings: Settings = request.app.state.settings
    response.delete_cookie(
        key=settings.auth_cookie_name,
        path="/",
        secure=settings.secure_cookies,
        httponly=True,
        samesite="lax",
    )
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=UserResponse)
async def current_user(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> UserResponse:
    return UserResponse(
        id=user.id,
        email=user.email,
        role=await load_user_role(session, user),
        status=user.status,
    )
