from uuid import UUID

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies.database import get_db_session
from app.models.identity import User
from app.security.tokens import InvalidAccessTokenError, decode_access_token
from app.services.audit import record_audit_event, safe_request_id
from app.services.auth import load_active_user, load_user_role


async def get_current_user(
    request: Request,
    session: AsyncSession = Depends(get_db_session),
) -> User:
    settings = request.app.state.settings
    encoded_token = request.cookies.get(settings.auth_cookie_name)
    user_id: UUID | None = None
    if encoded_token:
        try:
            user_id = decode_access_token(encoded_token, settings)
        except InvalidAccessTokenError:
            user_id = None

    user = (
        await load_active_user(session, user_id)
        if user_id is not None
        else None
    )
    if user is None:
        record_audit_event(
            session,
            event_type="auth.access_failed",
            actor_kind="anonymous",
            request_id=safe_request_id(request),
            event_data={"reason": "missing_or_invalid_token"},
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return user


async def get_current_administrator(
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_db_session),
) -> User:
    if await load_user_role(session, user) != "administrator":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator access required",
        )
    return user
