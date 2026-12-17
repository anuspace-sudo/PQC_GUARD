import asyncio

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditEvent
from app.models.identity import AdministratorBootstrapState, Role, User
from app.schemas.auth import RegisterRequest
from app.security.passwords import PasswordService, password_service


class BootstrapAlreadyCompleteError(RuntimeError):
    pass


async def bootstrap_initial_administrator(
    session: AsyncSession,
    email: str,
    password: str,
    passwords: PasswordService = password_service,
) -> User:
    validated = RegisterRequest(email=email, password=password)
    async with session.begin():
        bootstrap_state = await session.scalar(
            select(AdministratorBootstrapState)
            .where(AdministratorBootstrapState.id == 1)
            .with_for_update()
        )
        if bootstrap_state is None:
            raise RuntimeError("IAM migration is missing; apply Alembic migrations first")

        await session.execute(
            select(Role.id)
            .where(Role.id == "administrator")
            .with_for_update()
        )
        administrator_count = await session.scalar(
            select(func.count(User.id)).where(User.role_id == "administrator")
        )
        if bootstrap_state.consumed or (administrator_count or 0) > 0:
            raise BootstrapAlreadyCompleteError(
                "Administrator bootstrap is already complete"
            )

        user = User(
            email=str(validated.email).strip().casefold(),
            password_hash=await asyncio.to_thread(
                passwords.hash, validated.password
            ),
            role_id="administrator",
            status="active",
        )
        session.add(user)
        await session.flush()
        bootstrap_state.consumed = True
        session.add(
            AuditEvent(
                event_type="admin.bootstrap_created",
                actor_kind="system",
                target_user_id=user.id,
                event_data={"outcome": "success"},
            )
        )
    return user
