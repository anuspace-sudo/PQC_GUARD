from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app.api.dependencies.csrf import require_csrf
from app.core.config import Settings
from app.security.csrf import create_csrf_token, is_valid_csrf_token


def _request(
    settings: Settings, token: str, origin: str, header_token: str | None = None
) -> Request:
    csrf_header = header_token if header_token is not None else token
    headers = [
        (b"origin", origin.encode()),
        (b"cookie", f"pqc_csrf={token}".encode()),
        (b"x-csrf-token", csrf_header.encode()),
    ]
    return Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/api/v1/auth/login",
            "raw_path": b"/api/v1/auth/login",
            "query_string": b"",
            "headers": headers,
            "client": ("127.0.0.1", 50000),
            "server": ("localhost", 8000),
            "app": SimpleNamespace(state=SimpleNamespace(settings=settings)),
        }
    )


def test_signed_double_submit_token_verifies_and_detects_tampering() -> None:
    secret = "s" * 48
    token = create_csrf_token(secret)

    assert is_valid_csrf_token(token, secret)
    assert not is_valid_csrf_token(f"{token}x", secret)
    assert not is_valid_csrf_token("malformed", secret)
    assert not is_valid_csrf_token("é" + token[1:], secret)


@pytest.mark.asyncio
async def test_csrf_dependency_requires_matching_token_and_trusted_origin() -> None:
    settings = Settings(_env_file=None)
    token = create_csrf_token(settings.csrf_signing_secret)

    await require_csrf(_request(settings, token, "http://localhost:5173"))

    with pytest.raises(HTTPException) as origin_error:
        await require_csrf(_request(settings, token, "http://evil.example"))
    assert origin_error.value.status_code == 403

    with pytest.raises(HTTPException) as token_error:
        await require_csrf(
            _request(settings, token, "http://localhost:5173", "wrong")
        )
    assert token_error.value.status_code == 403


@pytest.mark.asyncio
async def test_csrf_endpoint_is_available_without_authentication() -> None:
    import httpx
    from fastapi import FastAPI

    from app.api.routes.auth import router

    settings = Settings(_env_file=None)
    application = FastAPI()
    application.state.settings = settings
    application.include_router(router, prefix="/api/v1/auth")

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://localhost",
    ) as client:
        response = await client.get("/api/v1/auth/csrf")

    assert response.status_code == 200
    token = response.json()["csrf_token"]
    assert is_valid_csrf_token(token, settings.csrf_signing_secret)
    assert "pqc_csrf=" in response.headers["set-cookie"]
    assert response.headers["cache-control"] == "no-store"
