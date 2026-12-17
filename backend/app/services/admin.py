from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.identity import Role, User
from app.schemas.admin import AdminUserUpdate
from app.services.audit import record_audit_event


class UserNotFoundError(LookupError):
    pass


class LastAdministratorError(RuntimeError):
    pass


async def list_users(session: AsyncSession) -> list[tuple[User, str]]:
    result = await session.execute(
        select(User, Role.id)
        .join(Role, Role.id == User.role_id)
        .order_by(User.email)
    )
    return list(result.all())


async def update_user(
    session: AsyncSession,
    *,
    actor_user_id: UUID,
    target_user_id: UUID,
    changes: AdminUserUpdate,
    request_id: str | None,
) -> tuple[User, str]:
    await session.execute(
        select(Role.id)
        .where(Role.id == "administrator")
        .with_for_update()
    )
    target = await session.scalar(
        select(User).where(User.id == target_user_id).with_for_update()
    )
    if target is None:
        raise UserNotFoundError

    new_role = changes.role if changes.role is not None else target.role_id
    new_status = changes.status if changes.status is not None else target.status
    removes_active_administrator = (
        target.role_id == "administrator"
        and target.status == "active"
        and (new_role != "administrator" or new_status != "active")
    )

    if removes_active_administrator:
        active_administrator_count = await session.scalar(
            select(func.count(User.id)).where(
                User.role_id == "administrator",
                User.status == "active",
            )
        )
        if active_administrator_count is not None and active_administrator_count <= 1:
            record_audit_event(
                session,
                event_type="admin.user_update_denied",
                actor_kind="user",
                actor_user_id=actor_user_id,
                target_user_id=target.id,
                request_id=request_id,
                event_data={"reason": "last_active_administrator"},
            )
            await session.commit()
            raise LastAdministratorError

    target.role_id = new_role
    target.status = new_status
    record_audit_event(
        session,
        event_type="admin.user_updated",
        actor_kind="user",
        actor_user_id=actor_user_id,
        target_user_id=target.id,
        request_id=request_id,
        event_data={"role": new_role, "status": new_status},
    )
    await session.commit()
    await session.refresh(target)
    return target, new_role
