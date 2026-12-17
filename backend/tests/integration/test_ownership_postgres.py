import asyncio
import ipaddress
import os
from pathlib import Path
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse
from uuid import uuid4

import httpx
import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from fastapi import FastAPI, Request
from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.routes import websites as websites_routes
from app.api.dependencies.current_user import get_current_user
from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.database import get_db_session
from app.api.routes.websites import router as websites_router
from app.core.config import Settings
from app.models.audit import AuditEvent
from app.models.identity import User
from app.services.ownership.urls import normalize_website_url
from app.services.ownership.verification import (
    WebsiteChallengeNotPendingError,
    WebsiteNotFoundError,
    WebsiteNotVerifiedError,
    WebsiteOwnershipService,
)


def _postgres_url() -> str:
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        pytest.skip("TEST_DATABASE_URL must point to a dedicated PostgreSQL test database")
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


class _FakeDnsResolver:
    def __init__(self) -> None:
        self.txt_records: tuple[str, ...] = ()
        self.txt_lookup_count = 0
        self.resolved_domains: list[str] = []
        self.txt_record_names: list[str] = []

    async def resolve_public_addresses(self, domain: str):
        self.resolved_domains.append(domain)
        return (ipaddress.ip_address("8.8.8.8"),)

    async def resolve_txt(self, record_name: str) -> tuple[str, ...]:
        self.txt_record_names.append(record_name)
        self.txt_lookup_count += 1
        return self.txt_records


class _RecordingRateLimiter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int]] = []

    async def consume(self, category: str, subject: str, limit: int) -> None:
        self.calls.append((category, subject, limit))


@pytest_asyncio.fixture
async def ownership_context():
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    owner_id, claimant_id, unrelated_id = uuid4(), uuid4(), uuid4()
    domain = f"ownership-{uuid4().hex}.example.org"
    users = [
        User(
            id=user_id,
            email=f"{user_id}@ownership-tests.example.org",
            password_hash="not-used-in-this-test",
            role_id="member",
            status="active",
        )
        for user_id in (owner_id, claimant_id, unrelated_id)
    ]
    async with session_factory() as session:
        session.add_all(users)
        await session.commit()

    context = {
        "engine": engine,
        "session_factory": session_factory,
        "owner_id": owner_id,
        "claimant_id": claimant_id,
        "unrelated_id": unrelated_id,
        "users": users,
        "domain": domain,
        "settings": Settings(
            _env_file=None,
            ownership_verification_key="test-ownership-key-" * 3,
        ),
        "dns": _FakeDnsResolver(),
    }
    try:
        yield context
    finally:
        async with session_factory() as session:
            await session.execute(
                delete(AuditEvent).where(
                    AuditEvent.actor_user_id.in_(
                        [owner_id, claimant_id, unrelated_id]
                    )
                    | AuditEvent.target_user_id.in_(
                        [owner_id, claimant_id, unrelated_id]
                    )
                )
            )
            await session.execute(
                delete(User).where(
                    User.id.in_([owner_id, claimant_id, unrelated_id])
                )
            )
            await session.commit()
        await engine.dispose()


def _service(context, session) -> WebsiteOwnershipService:
    return WebsiteOwnershipService(
        session, context["settings"], dns_resolver=context["dns"]
    )


@pytest.mark.asyncio
async def test_dns_verification_is_single_use_and_enables_assessment(
    ownership_context,
) -> None:
    context = ownership_context
    async with context["session_factory"]() as session:
        service = _service(context, session)
        website, challenge = await service.submit(
            context["owner_id"],
            normalize_website_url(f"https://{context['domain']}/"),
            "ownership-1",
        )
        assert challenge.status == "pending"
        assert challenge.attempts == 0

        website, challenge, token = await service.get_instructions(
            website.id, context["owner_id"]
        )
        assert len(token) >= 43
        assert token not in challenge.token_digest
        assert token not in challenge.token_ciphertext
        context["dns"].txt_records = (f"pqcguard-verification={token}",)

        outcome = await service.verify(
            website.id, context["owner_id"], "ownership-2"
        )
        assert outcome.verified
        assert outcome.challenge.status == "verified"
        assert outcome.challenge.token_ciphertext is None
        assert outcome.website.verified_at is not None
        assert (
            await service.get_verified_website(
                website.id, context["owner_id"]
            )
        ).id == website.id

        with pytest.raises(WebsiteChallengeNotPendingError):
            await service.verify(website.id, context["owner_id"], "ownership-3")


@pytest.mark.asyncio
async def test_expired_challenge_is_rejected_even_when_txt_matches(
    ownership_context,
) -> None:
    context = ownership_context
    async with context["session_factory"]() as session:
        service = _service(context, session)
        website, challenge = await service.submit(
            context["owner_id"],
            normalize_website_url(f"https://{context['domain']}/"),
            "ownership-expiry",
        )
        _, _, token = await service.get_instructions(website.id, context["owner_id"])
        context["dns"].txt_records = (f"pqcguard-verification={token}",)
        challenge.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        await session.commit()

        outcome = await service.verify(
            website.id, context["owner_id"], "ownership-expired"
        )

        assert not outcome.verified
        assert outcome.challenge.status == "expired"
        assert outcome.website.verified_at is None
        assert context["dns"].txt_lookup_count == 0


@pytest.mark.asyncio
async def test_five_mismatches_fail_challenge_and_resend_invalidates_old_token(
    ownership_context,
) -> None:
    context = ownership_context
    async with context["session_factory"]() as session:
        service = _service(context, session)
        website, first_challenge = await service.submit(
            context["owner_id"],
            normalize_website_url(f"https://{context['domain']}/"),
            "ownership-resend",
        )
        _, _, old_token = await service.get_instructions(
            website.id, context["owner_id"]
        )
        website, new_challenge = await service.resend(
            website.id, context["owner_id"], "ownership-resend-again"
        )
        assert first_challenge.status == "expired"
        assert not first_challenge.is_current
        assert new_challenge.is_current

        _, _, new_token = await service.get_instructions(
            website.id, context["owner_id"]
        )
        assert new_token != old_token
        context["dns"].txt_records = (f"pqcguard-verification={old_token}",)
        outcome = None
        for attempt in range(5):
            outcome = await service.verify(
                website.id, context["owner_id"], f"ownership-wrong-{attempt}"
            )
        assert outcome is not None and not outcome.verified
        assert outcome.challenge.status == "failed"
        assert outcome.challenge.attempts == 5

        with pytest.raises(WebsiteChallengeNotPendingError):
            await service.verify(website.id, context["owner_id"], "ownership-sixth")
        with pytest.raises(WebsiteNotVerifiedError):
            await service.get_verified_website(website.id, context["owner_id"])


@pytest.mark.asyncio
async def test_cross_user_access_is_hidden_and_transfer_requires_txt_proof(
    ownership_context,
) -> None:
    context = ownership_context
    async with context["session_factory"]() as session:
        service = _service(context, session)
        website, _ = await service.submit(
            context["owner_id"],
            normalize_website_url(f"https://{context['domain']}/"),
            "ownership-transfer-setup",
        )
        _, _, owner_token = await service.get_instructions(
            website.id, context["owner_id"]
        )
        context["dns"].txt_records = (f"pqcguard-verification={owner_token}",)
        await service.verify(website.id, context["owner_id"], "owner-proof")

        with pytest.raises(WebsiteNotFoundError):
            await service.get_status(website.id, context["unrelated_id"])

        _, transfer_challenge = await service.submit(
            context["claimant_id"],
            normalize_website_url(f"http://{context['domain']}/"),
            "ownership-transfer",
        )
        assert transfer_challenge.purpose == "transfer"
        assert website.owner_user_id == context["owner_id"]
        assert await service.get_verified_website(
            website.id, context["owner_id"]
        )

        _, _, claimant_token = await service.get_instructions(
            website.id, context["claimant_id"]
        )
        context["dns"].txt_records = (
            f"pqcguard-verification={claimant_token}",
        )
        outcome = await service.verify(
            website.id, context["claimant_id"], "transfer-proof"
        )

        assert outcome.verified
        assert outcome.website.owner_user_id == context["claimant_id"]
        assert outcome.website.verified_at is not None
        with pytest.raises(WebsiteNotFoundError):
            await service.get_verified_website(
                website.id, context["owner_id"]
            )
        assert await service.get_verified_website(
            website.id, context["claimant_id"]
        )


@pytest.mark.asyncio
async def test_status_endpoint_returns_404_for_an_unrelated_user(
    ownership_context,
) -> None:
    context = ownership_context
    async with context["session_factory"]() as session:
        website, _ = await _service(context, session).submit(
            context["owner_id"],
            normalize_website_url(f"https://{context['domain']}/"),
            "ownership-api",
        )

    application = FastAPI()
    application.state.settings = context["settings"]
    application.include_router(websites_router, prefix="/api/v1/websites")

    async def get_test_session():
        async with context["session_factory"]() as session:
            yield session

    async def get_unrelated_user() -> User:
        return next(
            user
            for user in context["users"]
            if user.id == context["unrelated_id"]
        )

    application.dependency_overrides[get_db_session] = get_test_session
    application.dependency_overrides[get_current_user] = get_unrelated_user
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        response = await client.get(
            f"/api/v1/websites/{website.id}/verification-status"
        )

    assert response.status_code == 404


@pytest.mark.asyncio
async def test_authenticated_api_submission_instructions_and_verification(
    ownership_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = ownership_context

    def service_with_mock_dns(
        session: AsyncSession, request: Request
    ) -> WebsiteOwnershipService:
        return WebsiteOwnershipService(
            session, request.app.state.settings, dns_resolver=context["dns"]
        )

    monkeypatch.setattr(
        websites_routes,
        "_service",
        service_with_mock_dns,
    )
    application = FastAPI()
    application.state.settings = context["settings"]
    rate_limiter = _RecordingRateLimiter()
    application.state.rate_limit_service = rate_limiter
    application.include_router(websites_router, prefix="/api/v1/websites")

    async def get_test_session():
        async with context["session_factory"]() as session:
            yield session

    async def get_owner_user() -> User:
        return next(
            user for user in context["users"] if user.id == context["owner_id"]
        )

    async def bypass_csrf_for_test() -> None:
        return None

    application.dependency_overrides[get_db_session] = get_test_session
    application.dependency_overrides[get_current_user] = get_owner_user
    application.dependency_overrides[require_csrf] = bypass_csrf_for_test
    client_ip = "203.0.113.8"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=application, client=(client_ip, 50000)
        ),
        base_url="http://test",
    ) as client:
        submitted = await client.post(
            "/api/v1/websites",
            json={"url": f"https://{context['domain']}/path"},
        )
        assert submitted.status_code == 201
        website_id = submitted.json()["id"]
        assert submitted.json()["status"] == "pending"

        instructions = await client.get(
            f"/api/v1/websites/{website_id}/verification-instructions"
        )
        assert instructions.status_code == 200
        assert instructions.headers["cache-control"] == "no-store"
        assert instructions.json()["record_name"] == (
            f"_pqcguard-verification.{context['domain']}"
        )
        record_value = instructions.json()["record_value"]
        context["dns"].txt_records = (record_value,)

        verified = await client.post(
            f"/api/v1/websites/{website_id}/verify"
        )
        assert verified.status_code == 200
        assert verified.json()["verified"] is True
        assert verified.json()["status"] == "verified"

        listed = await client.get("/api/v1/websites")
        status_response = await client.get(
            f"/api/v1/websites/{website_id}/verification-status"
        )

    assert listed.status_code == 200
    assert listed.json()[0]["status"] == "verified"
    assert status_response.status_code == 200
    assert status_response.json()["verified_at"] is not None
    assert rate_limiter.calls == [
        ("website-challenge-user", str(context["owner_id"]), 5),
        ("website-challenge-ip", client_ip, 5),
        (
            "website-challenge-domain",
            f"{context['owner_id']}:{context['domain']}",
            5,
        ),
        ("website-verify-user", str(context["owner_id"]), 5),
        (
            "website-verify-domain",
            f"{context['owner_id']}:{context['domain']}",
            5,
        ),
        ("website-verify-ip", client_ip, 5),
    ]
