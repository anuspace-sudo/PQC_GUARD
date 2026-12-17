import ipaddress

import httpx
import pytest
from fastapi import FastAPI
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from app.api.dependencies.database import get_db_session
from app.api.routes import auth as auth_routes
from app.core.config import Settings
from app.main import create_app
from app.security.proxy import TrustedProxyMiddleware
from app.services.rate_limit import RateLimitUnavailableError


class _RateLimiter:
    async def consume(self, category: str, subject: str, limit: int) -> None:
        return None


class _Session:
    pass


class _UnavailableRateLimiter:
    async def consume(self, category: str, subject: str, limit: int) -> None:
        raise RateLimitUnavailableError("offline")


class _RecordingRateLimiter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int]] = []

    async def consume(self, category: str, subject: str, limit: int) -> None:
        self.calls.append((category, subject, limit))


def _test_application(settings: Settings) -> FastAPI:
    application = FastAPI()
    application.state.settings = settings
    application.state.rate_limit_service = _RateLimiter()
    application.include_router(auth_routes.router, prefix="/api/v1/auth")

    async def get_test_session():
        yield _Session()

    application.dependency_overrides[get_db_session] = get_test_session
    return application


async def _csrf_headers(client: httpx.AsyncClient) -> dict[str, str]:
    response = await client.get("/api/v1/auth/csrf")
    assert response.status_code == 200
    return {
        "Origin": "http://localhost:5173",
        "X-CSRF-Token": response.json()["csrf_token"],
    }


@pytest.mark.asyncio
async def test_auth_rate_limit_uses_client_ip_from_trusted_nginx_proxy() -> None:
    rate_limiter = _RecordingRateLimiter()

    async def apply_limits(request: Request) -> JSONResponse:
        await auth_routes._apply_rate_limits(
            request,
            category="login",
            email="person@example.com",
            limit=5,
        )
        return JSONResponse({"client": request.client.host})

    application = Starlette(routes=[Route("/", apply_limits)])
    application.state.rate_limit_service = rate_limiter
    application.add_middleware(
        TrustedProxyMiddleware,
        trusted_networks=(ipaddress.ip_network("172.30.0.10/32"),),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=application, client=("172.30.0.10", 50000)
        ),
        base_url="http://test",
    ) as client:
        response = await client.get(
            "/",
            headers={
                "X-Forwarded-For": "203.0.113.8",
                "X-Forwarded-Proto": "https",
            },
        )

    assert response.json() == {"client": "203.0.113.8"}
    assert rate_limiter.calls == [
        ("login-ip", "203.0.113.8", 5),
        ("login-email", "person@example.com", 5),
    ]


@pytest.mark.asyncio
async def test_csrf_cookie_secure_flag_follows_environment_configuration() -> None:
    settings = Settings(_env_file=None, cookie_secure=True)
    application = _test_application(settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://localhost",
    ) as client:
        response = await client.get("/api/v1/auth/csrf")

    assert response.status_code == 200
    assert "pqc_csrf=" in response.headers["set-cookie"]
    assert "secure" in response.headers["set-cookie"].lower()
    assert "httponly" not in response.headers["set-cookie"].lower()


@pytest.mark.asyncio
async def test_registration_response_does_not_depend_on_existing_address(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    responses: list[tuple[int, dict[str, str]]] = []

    for existing in (False, True):
        class FakeAuthenticationService:
            async def register(self, *args, **kwargs):
                return None if existing else object()

        monkeypatch.setattr(
            auth_routes, "AuthenticationService", FakeAuthenticationService
        )
        application = _test_application(Settings(_env_file=None))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application),
            base_url="http://localhost",
        ) as client:
            headers = await _csrf_headers(client)
            response = await client.post(
                "/api/v1/auth/register",
                headers=headers,
                json={
                    "email": "person@example.com",
                    "password": "valid passphrase 123",
                },
            )
        responses.append((response.status_code, response.json()))

    assert responses[0] == responses[1]
    assert responses[0][0] == 202


@pytest.mark.asyncio
async def test_login_failure_response_is_generic_for_any_email(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class FakeAuthenticationService:
        async def authenticate(self, *args, **kwargs):
            return None

    monkeypatch.setattr(
        auth_routes, "AuthenticationService", FakeAuthenticationService
    )
    results: list[tuple[int, dict[str, str]]] = []

    for email in ("missing@example.com", "existing@example.com"):
        application = _test_application(Settings(_env_file=None))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application),
            base_url="http://localhost",
        ) as client:
            headers = await _csrf_headers(client)
            response = await client.post(
                "/api/v1/auth/login",
                headers=headers,
                json={"email": email, "password": "incorrect-password"},
            )
        results.append((response.status_code, response.json()))

    assert results[0] == results[1]
    assert results[0] == (
        401,
        {"detail": "Email or password is invalid."},
    )


@pytest.mark.asyncio
async def test_authentication_fails_closed_with_503_when_redis_is_unavailable() -> None:
    application = create_app(Settings(_env_file=None))
    application.state.rate_limit_service = _UnavailableRateLimiter()

    async def get_test_session():
        yield _Session()

    application.dependency_overrides[get_db_session] = get_test_session
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application),
            base_url="http://localhost",
        ) as client:
            headers = await _csrf_headers(client)
            response = await client.post(
                "/api/v1/auth/login",
                headers=headers,
                json={
                    "email": "person@example.com",
                    "password": "valid passphrase 123",
                },
            )
        assert response.status_code == 503
        assert response.json() == {
            "detail": "Authentication is temporarily unavailable."
        }
    finally:
        await application.state.db_engine.dispose()


@pytest.mark.asyncio
async def test_invalid_registration_does_not_echo_submitted_password() -> None:
    application = create_app(Settings(_env_file=None))

    async def get_test_session():
        yield _Session()

    application.dependency_overrides[get_db_session] = get_test_session
    try:
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=application),
            base_url="http://localhost",
        ) as client:
            headers = await _csrf_headers(client)
            response = await client.post(
                "/api/v1/auth/register",
                headers=headers,
                json={
                    "email": "person@example.com",
                    "password": "short",
                },
            )
        assert response.status_code == 422
        assert '"input":"short"' not in response.text
        assert '"input"' not in response.text
        assert '"type":"string_too_short"' in response.text
    finally:
        await application.state.db_engine.dispose()
