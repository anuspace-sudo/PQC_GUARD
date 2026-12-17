from types import SimpleNamespace
from uuid import uuid4

import pytest
from starlette.requests import Request

from app.api.routes.websites import _apply_rate_limits
from app.core.config import Settings
from app.models.identity import User


class _RecordingRateLimiter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int]] = []

    async def consume(self, category: str, subject: str, limit: int) -> None:
        self.calls.append((category, subject, limit))


@pytest.mark.asyncio
async def test_ownership_rate_limits_are_scoped_to_user_domain_and_ip() -> None:
    user_id = uuid4()
    rate_limiter = _RecordingRateLimiter()
    settings = Settings(_env_file=None, ownership_verification_rate_limit=5)
    request = Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/v1/websites",
            "raw_path": b"/api/v1/websites",
            "query_string": b"",
            "headers": [],
            "client": ("203.0.113.8", 50000),
            "server": ("test", 8000),
            "app": SimpleNamespace(
                state=SimpleNamespace(
                    rate_limit_service=rate_limiter,
                    settings=settings,
                )
            ),
        }
    )
    user = User(
        id=user_id,
        email="rate-limit@example.org",
        password_hash="not-used",
        role_id="member",
        status="active",
    )

    await _apply_rate_limits(request, user, "example.org", "verify")

    assert rate_limiter.calls == [
        ("website-verify-user", str(user_id), 5),
        ("website-verify-domain", f"{user_id}:example.org", 5),
        ("website-verify-ip", "203.0.113.8", 5),
    ]
