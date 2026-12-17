import asyncio
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.identity import Role, User
from app.services.audit import record_audit_event
from app.security.passwords import PasswordService, password_service


def normalize_email(email: str) -> str:
    return email.strip().casefold()


class AuthenticationService:
    def __init__(self, passwords: PasswordService = password_service) -> None:
        self._passwords = passwords

    async def register(
        self, session: AsyncSession, email: str, password: str, request_id: str | None
    ) -> None:
        normalized_email = normalize_email(email)
        password_hash = await asyncio.to_thread(self._passwords.hash, password)

        async with session.begin():
            user = User(
                email=normalized_email,
                password_hash=password_hash,
                role_id="member",
                status="pending",
            )
            created_user: User | None = user
            try:
                async with session.begin_nested():
                    session.add(user)
                    await session.flush()
            except IntegrityError:
                existing_user_id = await session.scalar(
                    select(User.id).where(User.email == normalized_email)
                )
                if existing_user_id is None:
                    raise
                created_user = None

            record_audit_event(
                session,
                event_type="auth.registration_requested",
                actor_kind="anonymous",
                target_user_id=created_user.id if created_user is not None else None,
                request_id=request_id,
                event_data={"outcome": "accepted"},
            )

    async def authenticate(
        self, session: AsyncSession, email: str, password: str, request_id: str | None
    ) -> User | None:
        normalized_email = normalize_email(email)
        async with session.begin():
            user = await session.scalar(select(User).where(User.email == normalized_email))
            hash_to_check = (
                user.password_hash if user is not None else self._passwords.dummy_hash
            )
            password_matches = await asyncio.to_thread(
                self._passwords.verify, hash_to_check, password
            )
            if user is not None and password_matches and user.status == "active":
                record_audit_event(
                    session,
                    event_type="auth.login_succeeded",
                    actor_kind="user",
                    actor_user_id=user.id,
                    request_id=request_id,
                    event_data={"outcome": "success"},
                )
                return user

            record_audit_event(
                session,
                event_type="auth.login_failed",
                actor_kind="anonymous",
                target_user_id=user.id if user is not None else None,
                request_id=request_id,
                event_data={"reason": "invalid_credentials"},
            )
            return None


async def load_active_user(session: AsyncSession, user_id: UUID) -> User | None:
    user = await session.scalar(select(User).where(User.id == user_id))
    if user is None or user.status != "active":
        return None
    return user


async def load_user_role(session: AsyncSession, user: User) -> str:
    role = await session.get(Role, user.role_id)
    if role is None:
        raise RuntimeError("User role is missing")
    return role.id
