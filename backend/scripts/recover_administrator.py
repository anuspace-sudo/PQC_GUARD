import asyncio
from getpass import getpass

from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import get_settings
from app.core.database import create_database_engine
from app.services.admin_recovery import (
    AdministratorRecoveryDeniedError,
    recover_pending_administrator,
    record_recovery_denial,
    recovery_confirmation_phrase,
)
from app.services.rate_limit import (
    RateLimitExceededError,
    RateLimitService,
    RateLimitUnavailableError,
)
from app.services.redis import RedisConnectionManager


async def _audit_failure(
    session_factory: async_sessionmaker,
    reason: str,
) -> None:
    async with session_factory() as session:
        await record_recovery_denial(session, reason=reason)


async def recover_administrator(
    email: str,
    supplied_credential: str,
    confirmation: str,
) -> None:
    settings = get_settings()
    if settings.admin_recovery_secret is None:
        raise SystemExit("Administrator recovery is disabled.")

    engine = create_database_engine(settings)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    redis_manager = RedisConnectionManager(settings.redis_url)
    try:
        try:
            await redis_manager.connect()
            rate_limiter = RateLimitService(redis_manager, settings)
        except (RedisError, TimeoutError, OSError, RuntimeError):
            await _audit_failure(session_factory, "rate_limit_unavailable")
            raise SystemExit(
                "Administrator recovery is unavailable because rate limiting is unavailable."
            ) from None

        async with session_factory() as session:
            try:
                await recover_pending_administrator(
                    session,
                    email=email,
                    supplied_credential=supplied_credential,
                    configured_credential=(
                        settings.admin_recovery_secret.get_secret_value()
                    ),
                    confirmation=confirmation,
                    rate_limiter=rate_limiter,
                    rate_limit=settings.admin_recovery_rate_limit,
                )
            except RateLimitExceededError:
                await _audit_failure(session_factory, "rate_limited")
                raise SystemExit(
                    "Administrator recovery is rate limited. Try again later."
                ) from None
            except RateLimitUnavailableError:
                await _audit_failure(session_factory, "rate_limit_unavailable")
                raise SystemExit(
                    "Administrator recovery is unavailable because rate limiting is unavailable."
                ) from None
            except AdministratorRecoveryDeniedError:
                raise SystemExit("Administrator recovery was denied.") from None
    finally:
        await redis_manager.close()
        await engine.dispose()


def main() -> None:
    settings = get_settings()
    if settings.admin_recovery_secret is None:
        raise SystemExit("Administrator recovery is disabled.")

    email = input("PQC Guard account email: ").strip()
    supplied_credential = getpass("Administrator recovery credential: ")
    confirmation = input(
        f"Type {recovery_confirmation_phrase(email)} to confirm promotion: "
    )
    asyncio.run(
        recover_administrator(email, supplied_credential, confirmation)
    )
    print("Administrator recovery completed.")


if __name__ == "__main__":
    main()
