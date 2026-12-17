import hmac
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.identity import AdministratorRecoveryState, Role, User
from app.services.audit import record_audit_event
from app.services.auth import normalize_email
from app.services.rate_limit import RateLimitService


class AdministratorRecoveryDeniedError(RuntimeError):
    pass


class AdministratorRecoveryUnavailableError(RuntimeError):
    pass


def recovery_confirmation_phrase(email: str) -> str:
    return f"PROMOTE {normalize_email(email)}"


async def record_recovery_denial(
    session: AsyncSession,
    *,
    reason: str,
    target_user_id: UUID | None = None,
) -> None:
    async with session.begin():
        record_audit_event(
            session,
            event_type="admin.recovery_denied",
            actor_kind="system",
            target_user_id=target_user_id,
            event_data={"reason": reason},
        )


async def recover_pending_administrator(
    session: AsyncSession,
    *,
    email: str,
    supplied_credential: str,
    configured_credential: str,
    confirmation: str,
    rate_limiter: RateLimitService,
    rate_limit: int,
) -> User:
    await rate_limiter.consume(
        "admin-recovery-cli",
        "local-cli",
        rate_limit,
    )

    credentials_match = hmac.compare_digest(
        supplied_credential.encode("utf-8"),
        configured_credential.encode("utf-8"),
    )
    if not configured_credential or not credentials_match:
        await record_recovery_denial(session, reason="credential_invalid")
        raise AdministratorRecoveryDeniedError("Administrator recovery was denied.")

    normalized_email = normalize_email(email)
    expected_confirmation = recovery_confirmation_phrase(normalized_email)
    if not hmac.compare_digest(
        confirmation.encode("utf-8"),
        expected_confirmation.encode("utf-8"),
    ):
        await record_recovery_denial(session, reason="confirmation_mismatch")
        raise AdministratorRecoveryDeniedError("Administrator recovery was denied.")

    denial_reason: str | None = None
    target: User | None = None
    async with session.begin():
        recovery_state = await session.scalar(
            select(AdministratorRecoveryState)
            .where(AdministratorRecoveryState.id == 1)
            .with_for_update()
        )
        if recovery_state is None:
            raise AdministratorRecoveryUnavailableError(
                "Administrator recovery state is unavailable; apply the migration."
            )
        if recovery_state.consumed:
            denial_reason = "already_consumed"
        else:
            await session.scalar(
                select(Role.id)
                .where(Role.id == "administrator")
                .with_for_update()
            )
            target = await session.scalar(
                select(User)
                .where(User.email == normalized_email)
                .with_for_update()
            )
            active_administrator_count = await session.scalar(
                select(func.count(User.id)).where(
                    User.role_id == "administrator",
                    User.status == "active",
                )
            )
            if target is None:
                denial_reason = "target_not_eligible"
            elif target.role_id != "member" or target.status != "pending":
                denial_reason = "target_not_eligible"
            elif not active_administrator_count:
                denial_reason = "no_active_administrator"

        if denial_reason is not None:
            record_audit_event(
                session,
                event_type="admin.recovery_denied",
                actor_kind="system",
                target_user_id=target.id if target is not None else None,
                event_data={"reason": denial_reason},
            )
        else:
            if target is None:
                raise AdministratorRecoveryUnavailableError(
                    "Administrator recovery target is unavailable."
                )
            target.role_id = "administrator"
            target.status = "active"
            recovery_state.consumed = True
            record_audit_event(
                session,
                event_type="admin.recovery_completed",
                actor_kind="system",
                target_user_id=target.id,
                event_data={"method": "local_cli", "outcome": "success"},
            )

    if denial_reason is not None:
        raise AdministratorRecoveryDeniedError("Administrator recovery was denied.")
    if target is None:
        raise AdministratorRecoveryUnavailableError(
            "Administrator recovery target is unavailable."
        )
    await session.refresh(target)
    return target
