import asyncio
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.dependencies.database import get_db_session
from app.core.config import Settings
from app.main import create_app
from app.models.audit import AuditEvent
from app.models.identity import User
from app.models.local_lab import LocalLabAssessment, LocalLabTarget
from app.models.website import Website
from app.security.csrf import create_csrf_token
from app.security.tokens import create_access_token
from app.services.local_lab import LocalLabInspector, LocalLabProbeResult


def _postgres_url() -> str:
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        pytest.skip(
            "TEST_DATABASE_URL must point to a dedicated PostgreSQL test database"
        )
    database_name = urlparse(value).path.lstrip("/").split("?", 1)[0]
    if not database_name.endswith("_test") or database_name == "pqc_guard":
        pytest.fail("TEST_DATABASE_URL must use a dedicated database ending in '_test'")
    return value


def _upgrade_test_database(database_url: str) -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    config = Config(str(backend_dir / "alembic.ini"))
    config.set_main_option("script_location", str(backend_dir / "alembic"))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    command.upgrade(config, "head")


class _RecordingRateLimiter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int]] = []

    async def consume(self, category: str, subject: str, limit: int) -> None:
        self.calls.append((category, subject, limit))


@pytest_asyncio.fixture
async def local_lab_context():
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    administrator_id, member_id = uuid4(), uuid4()
    website_id = uuid4()
    administrator = User(
        id=administrator_id,
        email=f"{administrator_id}@local-lab-tests.example.org",
        password_hash="not-used-in-this-test",
        role_id="administrator",
        status="active",
    )
    member = User(
        id=member_id,
        email=f"{member_id}@local-lab-tests.example.org",
        password_hash="not-used-in-this-test",
        role_id="member",
        status="active",
    )
    website = Website(
        id=website_id,
        owner_user_id=administrator_id,
        domain=f"unverified-{uuid4().hex}.example.org",
        scheme="https",
    )
    async with session_factory() as session:
        session.add_all([administrator, member, website])
        await session.commit()

    settings = Settings(
        _env_file=None,
        environment="test",
        trusted_origins="http://test",
        local_lab_timeout_seconds=1,
    )
    application = create_app(settings)
    application.state.session_factory = session_factory
    application.state.rate_limit_service = _RecordingRateLimiter()

    async def get_test_session():
        async with session_factory() as session:
            yield session

    application.dependency_overrides[get_db_session] = get_test_session

    context: dict[str, Any] = {
        "application": application,
        "engine": engine,
        "session_factory": session_factory,
        "administrator": administrator,
        "administrator_id": administrator_id,
        "member_id": member_id,
        "website_id": website_id,
        "settings": settings,
    }
    try:
        yield context
    finally:
        async with session_factory() as session:
            user_ids = [administrator_id, member_id]
            target_ids = select(LocalLabTarget.id).where(
                LocalLabTarget.registered_by_user_id.in_(user_ids)
            )
            await session.execute(
                delete(AuditEvent).where(
                    AuditEvent.actor_user_id.in_(user_ids)
                    | AuditEvent.target_user_id.in_(user_ids)
                )
            )
            await session.execute(
                delete(LocalLabAssessment).where(
                    LocalLabAssessment.requested_by_user_id.in_(user_ids)
                )
            )
            await session.execute(
                delete(LocalLabTarget).where(LocalLabTarget.id.in_(target_ids))
            )
            await session.execute(
                delete(Website).where(Website.owner_user_id.in_(user_ids))
            )
            await session.execute(delete(User).where(User.id.in_(user_ids)))
            await session.commit()
        await engine.dispose()
        await application.state.db_engine.dispose()


def _authenticated_client(context: dict[str, Any], user_id: UUID):
    settings: Settings = context["settings"]
    token, _ = create_access_token(user_id, settings)
    csrf_token = create_csrf_token(settings.csrf_signing_secret)
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=context["application"],
            client=("198.51.100.25", 50000),
        ),
        base_url="http://test",
        cookies={
            settings.auth_cookie_name: token,
            "pqc_csrf": csrf_token,
        },
        headers={
            "Origin": "http://test",
            "X-CSRF-Token": csrf_token,
        },
    )
    return client


@pytest.mark.asyncio
async def test_authenticated_local_lab_registration_assessment_and_public_guard(
    local_lab_context,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    context = local_lab_context
    persisted_probe = LocalLabProbeResult(
        status="completed",
        result={
            "target_label": "OWASP Juice Shop",
            "protocol": "http",
            "connectivity": "reachable",
            "http_status_code": 200,
            "response_header_bytes_observed": 128,
            "response_body_read": False,
            "redirect_observed": False,
            "security_headers": {
                "content-security-policy": "present",
                "referrer-policy": "missing",
                "x-content-type-options": "present",
                "x-frame-options": "missing",
            },
            "tls_assessment": "not_assessed",
            "cryptographic_inventory": "not_performed",
            "pqc_compatibility": "not_assessed",
            "limitations": ["TLS was not assessed."],
        },
        failure_code=None,
    )

    async def inspect_target(self: LocalLabInspector) -> LocalLabProbeResult:
        return persisted_probe

    monkeypatch.setattr(LocalLabInspector, "inspect", inspect_target)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=context["application"],
            client=("172.29.0.10", 50000),
        ),
        base_url="http://test",
    ) as lab_network_client:
        blocked_peer = await lab_network_client.get(
            "/",
            headers={"X-Forwarded-For": "203.0.113.15"},
        )
    assert blocked_peer.status_code == 403

    async with _authenticated_client(context, context["member_id"]) as client:
        denied = await client.post(
            "/api/v1/local-lab/targets",
            json={
                "target_type": "juice_shop",
                "authorization_confirmed": True,
            },
        )
        assert denied.status_code == 403

    async with _authenticated_client(context, context["administrator_id"]) as client:
        missing_consent = await client.post(
            "/api/v1/local-lab/targets",
            json={
                "target_type": "juice_shop",
                "authorization_confirmed": False,
            },
        )
        assert missing_consent.status_code == 422

        arbitrary_url = await client.post(
            "/api/v1/local-lab/targets",
            json={
                "target_type": "juice_shop",
                "authorization_confirmed": True,
                "url": "http://169.254.169.254/",
            },
        )
        assert arbitrary_url.status_code == 422

        registered = await client.post(
            "/api/v1/local-lab/targets",
            json={
                "target_type": "juice_shop",
                "authorization_confirmed": True,
            },
        )
        assert registered.status_code == 201
        target_id = registered.json()["id"]
        duplicate = await client.post(
            "/api/v1/local-lab/targets",
            json={
                "target_type": "juice_shop",
                "authorization_confirmed": True,
            },
        )
        assert duplicate.status_code == 409

        missing_assessment_consent = await client.post(
            f"/api/v1/local-lab/targets/{target_id}/assessments",
            json={"authorization_confirmed": False},
        )
        assert missing_assessment_consent.status_code == 422

        assessment_response = await client.post(
            f"/api/v1/local-lab/targets/{target_id}/assessments",
            json={"authorization_confirmed": True},
        )
        assert assessment_response.status_code == 201
        assessment_id = assessment_response.json()["id"]
        assert assessment_response.json()["status"] == "completed"
        assert assessment_response.json()["result"]["tls_assessment"] == "not_assessed"

        detail = await client.get(
            f"/api/v1/local-lab/assessments/{assessment_id}"
        )
        history = await client.get("/api/v1/local-lab/assessments")
        assert detail.status_code == 200
        assert detail.json()["id"] == assessment_id
        assert history.status_code == 200
        assert [item["id"] for item in history.json()] == [assessment_id]

        public_assessment = await client.post(
            "/api/v1/assessments",
            headers={"Idempotency-Key": "local-lab-public-guard-001"},
            json={
                "website_id": str(context["website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
        )
        assert public_assessment.status_code == 404

    async with context["session_factory"]() as session:
        stored = await session.get(LocalLabAssessment, UUID(assessment_id))
        audit_events = list(
            (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.actor_user_id == context["administrator_id"],
                        AuditEvent.event_type.like("local_lab.%"),
                    )
                )
            ).all()
        )
    assert stored is not None
    assert stored.status == "completed"
    assert stored.result == persisted_probe.result
    assert {
        event.event_type for event in audit_events
    } == {
        "local_lab.target_registered",
        "local_lab.assessment_requested",
        "local_lab.assessment_completed",
    }
    local_rate_limit_calls = [
        call
        for call in context["application"].state.rate_limit_service.calls
        if call[0].startswith("local-lab-")
    ]
    assert local_rate_limit_calls == [
        ("local-lab-target-user", str(context["administrator_id"]), 3),
        ("local-lab-target-user", str(context["administrator_id"]), 3),
        ("local-lab-assessment-user", str(context["administrator_id"]), 3),
        ("local-lab-assessment-ip", "198.51.100.25", 3),
    ]
