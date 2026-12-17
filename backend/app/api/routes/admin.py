from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.current_user import get_current_administrator
from app.api.dependencies.database import get_db_session
from app.models.identity import User
from app.schemas.admin import AdminUserResponse, AdminUserUpdate
from app.services.admin import (
    LastAdministratorError,
    UserNotFoundError,
    list_users,
    update_user,
)
from app.services.audit import safe_request_id
from app.services.auth import load_user_role

router = APIRouter()


@router.get("/users", response_model=list[AdminUserResponse])
async def get_users(
    session: AsyncSession = Depends(get_db_session),
    _: User = Depends(get_current_administrator),
) -> list[AdminUserResponse]:
    users = await list_users(session)
    return [
        AdminUserResponse(
            id=user.id,
            email=user.email,
            role=role,
            status=user.status,
        )
        for user, role in users
    ]


@router.patch(
    "/users/{user_id}",
    response_model=AdminUserResponse,
    dependencies=[Depends(require_csrf)],
)
async def patch_user(
    user_id: UUID,
    payload: AdminUserUpdate,
    request: Request,
    session: AsyncSession = Depends(get_db_session),
    actor: User = Depends(get_current_administrator),
) -> AdminUserResponse:
    try:
        user, role = await update_user(
            session,
            actor_user_id=actor.id,
            target_user_id=user_id,
            changes=payload,
            request_id=safe_request_id(request),
        )
    except UserNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        ) from exc
    except LastAdministratorError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="The final active administrator cannot be changed.",
        ) from exc

    return AdminUserResponse(
        id=user.id,
        email=user.email,
        role=role,
        status=user.status,
    )
