from unittest.mock import AsyncMock

import httpx
import pytest

from app.main import app
from app.services.health import HealthService


@pytest.mark.asyncio
async def test_root_endpoint() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as client:
        response = await client.get("/")

    assert response.status_code == 200
    assert response.json() == {"name": "PQC Guard", "status": "ok"}


@pytest.mark.asyncio
async def test_cors_allows_assessment_and_authorized_input_headers() -> None:
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://test",
    ) as client:
        response = await client.options(
            "/api/v1/assessments",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": (
                    "content-type,idempotency-key,"
                    "x-csrf-token,x-input-filename,"
                    "x-source-input-authorization"
                ),
            },
        )

    assert response.status_code == 200
    allowed_headers = response.headers["access-control-allow-headers"].lower()
    assert "idempotency-key" in allowed_headers
    assert "x-source-input-authorization" in allowed_headers


@pytest.mark.parametrize(
    ("redis_status", "expected_status_code", "expected_health_status"),
    [("ok", 200, "ok"), ("unavailable", 503, "degraded")],
)
@pytest.mark.asyncio
async def test_health_endpoint_reports_dependency_status(
    monkeypatch: pytest.MonkeyPatch,
    redis_status: str,
    expected_status_code: int,
    expected_health_status: str,
) -> None:
    monkeypatch.setattr(HealthService, "_check_postgres", AsyncMock(return_value="ok"))
    monkeypatch.setattr(
        HealthService, "_check_redis", AsyncMock(return_value=redis_status)
    )

    transport = httpx.ASGITransport(app=app)
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(
            transport=transport,
            base_url="http://test",
        ) as client:
            response = await client.get("/api/v1/health")

    assert response.status_code == expected_status_code
    assert response.json()["status"] == expected_health_status
