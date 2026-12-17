from unittest.mock import AsyncMock

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.main import create_app
from app.services.admin_recovery import (
    recover_pending_administrator,
    recovery_confirmation_phrase,
)
from app.services.rate_limit import RateLimitUnavailableError


def test_recovery_secret_is_disabled_when_blank() -> None:
    settings = Settings(_env_file=None, admin_recovery_secret="")

    assert settings.admin_recovery_secret is None


def test_recovery_secret_requires_at_least_32_bytes() -> None:
    with pytest.raises(ValidationError, match="at least 32 bytes"):
        Settings(_env_file=None, admin_recovery_secret="too-short")


def test_recovery_confirmation_uses_normalized_account_email() -> None:
    assert recovery_confirmation_phrase(" Pending.User@Example.com ") == (
        "PROMOTE pending.user@example.com"
    )


def test_recovery_rate_limit_has_a_separate_setting() -> None:
    settings = Settings(_env_file=None, admin_recovery_rate_limit=2)

    assert settings.admin_recovery_rate_limit == 2


@pytest.mark.asyncio
async def test_recovery_fails_closed_before_database_work_if_rate_limit_is_unavailable() -> None:
    class _UnavailableLimiter:
        async def consume(self, category: str, subject: str, limit: int) -> None:
            raise RateLimitUnavailableError("offline")

    session = AsyncMock()
    with pytest.raises(RateLimitUnavailableError):
        await recover_pending_administrator(
            session,
            email="pending@example.com",
            supplied_credential="not-a-real-credential",
            configured_credential="configured-test-credential-value",
            confirmation="PROMOTE pending@example.com",
            rate_limiter=_UnavailableLimiter(),
            rate_limit=3,
        )

    session.begin.assert_not_called()
    session.scalar.assert_not_awaited()


@pytest.mark.asyncio
async def test_recovery_is_not_exposed_as_an_http_route() -> None:
    application = create_app(Settings(_env_file=None))
    try:
        assert not any(
            "recover" in route.path.casefold()
            for route in application.routes
            if hasattr(route, "path")
        )
    finally:
        await application.state.db_engine.dispose()
