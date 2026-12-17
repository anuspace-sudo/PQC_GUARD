import asyncio
import io
import json
import os
import zipfile
from unittest.mock import AsyncMock
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path
from urllib.parse import urlparse
from uuid import UUID, uuid4

import httpx
import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from fastapi import FastAPI
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DataError, IntegrityError, SQLAlchemyError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.dependencies.csrf import require_csrf
from app.api.dependencies.current_user import get_current_user
from app.api.dependencies.database import get_db_session
from app.api.routes.assessments import router as assessments_router
from app.api.routes.digital_twins import router as digital_twins_router
from app.core.config import Settings
from app.models.assessment import (
    AssessmentFinding,
    AssessmentFindingEvidence,
    AssessmentObservation,
    AssessmentRun,
)
from app.models.audit import AuditEvent
from app.models.digital_twin import (
    DigitalTwinBenchmarkExecution,
    DigitalTwinBenchmarkMeasurement,
    DigitalTwinComponent,
    DigitalTwinDependency,
    DigitalTwinInput,
    DigitalTwinPqcMigrationRecommendation,
    DigitalTwinPqcImpactReport,
    DigitalTwinPqcMigrationPackage,
    DigitalTwinPqcSimulationRun,
)
from app.models.identity import User
from app.models.website import Website
from app.services.assessment import ASSESSMENT_AUTHORIZATION_POLICY_VERSION
from app.services.scanning.assessment import (
    AssessmentNotEligibleError,
    TLSAssessmentService,
)
from app.services.scanning.dns import DNSResolutionError
from app.services.scanning.observations import build_tls_observations
from app.services.scanning.tls import TLSProbeResult
from app.services.vulnerability.generation import (
    generate_findings_for_assessment,
)
from app.services.digital_twin.benchmark_profiles import (
    ALL_BENCHMARK_PROFILES,
    BENCHMARK_PROFILES,
    PQC_BENCHMARK_PROFILES,
    get_benchmark_profile,
)
from app.services.digital_twin.benchmark_runner import run_operation
from app.services.digital_twin.benchmark_service import create_benchmark_execution
from app.services.digital_twin.pqc_simulation_service import (
    CLASSICAL_PROFILES,
    SIMULATION_AUTHORIZATION_POLICY_VERSION,
)
from app.workers.digital_twin_benchmark_supervisor import (
    BenchmarkLeaseLostError,
    BenchmarkSupervisor,
    BenchmarkSupervisorSettings,
    _validate_runner_result,
)
from app.workers.assessment_worker import (
    AssessmentLeaseLostError,
    AssessmentWorker,
)
from app.workers import assessment_worker as assessment_worker_module
from app.workers.config import AssessmentWorkerSettings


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
async def assessment_context():
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    owner_id, other_id = uuid4(), uuid4()
    verified_website_id, unverified_website_id = uuid4(), uuid4()
    owner = User(
        id=owner_id,
        email=f"{owner_id}@assessment-tests.example.org",
        password_hash="not-used-in-this-test",
        role_id="member",
        status="active",
    )
    other_user = User(
        id=other_id,
        email=f"{other_id}@assessment-tests.example.org",
        password_hash="not-used-in-this-test",
        role_id="member",
        status="active",
    )
    verified_website = Website(
        id=verified_website_id,
        owner_user_id=owner_id,
        domain=f"verified-{uuid4().hex}.example.org",
        scheme="https",
        verified_at=datetime.now(timezone.utc),
    )
    unverified_website = Website(
        id=unverified_website_id,
        owner_user_id=owner_id,
        domain=f"unverified-{uuid4().hex}.example.org",
        scheme="https",
    )
    other_website = Website(
        owner_user_id=other_id,
        domain=f"other-{uuid4().hex}.example.org",
        scheme="https",
        verified_at=datetime.now(timezone.utc),
    )
    async with session_factory() as session:
        session.add_all(
            [owner, other_user, verified_website, unverified_website, other_website]
        )
        await session.commit()

    context = {
        "engine": engine,
        "session_factory": session_factory,
        "owner": owner,
        "other_user": other_user,
        "owner_id": owner_id,
        "other_id": other_id,
        "verified_website_id": verified_website_id,
        "unverified_website_id": unverified_website_id,
        "other_website_id": other_website.id,
        "settings": Settings(_env_file=None),
    }
    try:
        yield context
    finally:
        async with session_factory() as session:
            user_ids = [owner_id, other_id]
            await session.execute(
                delete(AuditEvent).where(
                    AuditEvent.actor_user_id.in_(user_ids)
                    | AuditEvent.target_user_id.in_(user_ids)
                )
            )
            await session.execute(
                delete(AssessmentRun).where(
                    AssessmentRun.requested_by_user_id.in_(user_ids)
                )
            )
            await session.execute(
                delete(Website).where(Website.owner_user_id.in_(user_ids))
            )
            await session.execute(delete(User).where(User.id.in_(user_ids)))
            await session.commit()
        await engine.dispose()


def _application(context, *, override_csrf: bool = True):
    application = FastAPI()
    application.state.settings = context["settings"]
    application.state.rate_limit_service = _RecordingRateLimiter()
    application.include_router(
        assessments_router, prefix="/api/v1/assessments"
    )
    application.include_router(digital_twins_router, prefix="/api/v1")

    async def get_test_session():
        async with context["session_factory"]() as session:
            yield session

    async def get_owner() -> User:
        return context["owner"]

    async def allow_csrf_for_test() -> None:
        return None

    application.dependency_overrides[get_db_session] = get_test_session
    application.dependency_overrides[get_current_user] = get_owner
    if override_csrf:
        application.dependency_overrides[require_csrf] = allow_csrf_for_test
    return application


@pytest.mark.asyncio
async def test_assessment_request_is_persisted_audited_and_rate_limited(
    assessment_context,
) -> None:
    context = assessment_context
    application = _application(context)
    client_ip = "203.0.113.8"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(
            app=application, client=(client_ip, 50000)
        ),
        base_url="http://test",
    ) as client:
        response = await client.post(
            "/api/v1/assessments",
            json={
                "website_id": str(context["verified_website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
            headers={"Idempotency-Key": "assessment-test-request-001"},
        )
        assert response.status_code == 202
        body = response.json()
        assert body["status"] == "queued"
        assert body["scope"] == "tls"
        assessment_id = UUID(body["id"])

        status_response = await client.get(
            f"/api/v1/assessments/{assessment_id}"
        )
        list_response = await client.get("/api/v1/assessments")
        async def get_other_user() -> User:
            return context["other_user"]

        application.dependency_overrides[get_current_user] = get_other_user
        unrelated_status = await client.get(
            f"/api/v1/assessments/{assessment_id}"
        )
        unrelated_list = await client.get("/api/v1/assessments")

    assert status_response.status_code == 200
    assert status_response.json()["id"] == str(assessment_id)
    assert list_response.status_code == 200
    assert [item["id"] for item in list_response.json()] == [str(assessment_id)]
    assert unrelated_status.status_code == 404
    assert unrelated_list.json() == []
    assert application.state.rate_limit_service.calls == [
        ("assessment-create-user", str(context["owner_id"]), 5),
        ("assessment-create-ip", client_ip, 5),
        (
            "assessment-create-website",
            f"{context['owner_id']}:{context['verified_website_id']}",
            5,
        ),
    ]

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment_id)
        audit = await session.scalar(
            select(AuditEvent).where(
                AuditEvent.event_type == "assessment.requested",
                AuditEvent.actor_user_id == context["owner_id"],
            )
        )
    assert stored is not None
    assert stored.authorization_confirmed_at is not None
    assert (
        stored.authorization_policy_version
        == ASSESSMENT_AUTHORIZATION_POLICY_VERSION
    )
    assert audit is not None
    assert audit.event_data["scope"] == "tls"


@pytest.mark.asyncio
async def test_assessment_rejects_unverified_and_other_users_websites(
    assessment_context,
) -> None:
    context = assessment_context
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        for website_id in (
            context["unverified_website_id"],
            context["other_website_id"],
        ):
            response = await client.post(
                "/api/v1/assessments",
                json={
                    "website_id": str(website_id),
                    "scope": "tls",
                    "authorization_confirmed": True,
                },
                headers={"Idempotency-Key": "assessment-test-request-001"},
            )
            assert response.status_code == 404

    async with context["session_factory"]() as session:
        assessment_id = await session.scalar(
            select(AssessmentRun.id).where(
                AssessmentRun.requested_by_user_id == context["owner_id"]
            )
        )
    assert assessment_id is None


@pytest.mark.asyncio
async def test_assessment_creation_requires_csrf(
    assessment_context,
) -> None:
    context = assessment_context
    application = _application(context, override_csrf=False)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        response = await client.post(
            "/api/v1/assessments",
            json={
                "website_id": str(context["verified_website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
            headers={"Idempotency-Key": "assessment-test-request-001"},
        )

    assert response.status_code == 403


@pytest.mark.asyncio
async def test_assessment_creation_requires_a_valid_idempotency_key(
    assessment_context,
) -> None:
    context = assessment_context
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        missing = await client.post(
            "/api/v1/assessments",
            json={
                "website_id": str(context["verified_website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
        )
        malformed = await client.post(
            "/api/v1/assessments",
            json={
                "website_id": str(context["verified_website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
            headers={"Idempotency-Key": "not valid"},
        )

    assert missing.status_code == 422
    assert malformed.status_code == 422


@pytest.mark.asyncio
async def test_idempotent_concurrent_submissions_create_one_assessment(
    assessment_context,
) -> None:
    context = assessment_context
    application = _application(context)
    payload = {
        "website_id": str(context["verified_website_id"]),
        "scope": "tls",
        "authorization_confirmed": True,
    }
    headers = {"Idempotency-Key": "assessment-concurrent-request-001"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        responses = await asyncio.gather(
            client.post(
                "/api/v1/assessments", json=payload, headers=headers
            ),
            client.post(
                "/api/v1/assessments", json=payload, headers=headers
            ),
        )

    assert [response.status_code for response in responses] == [202, 202]
    assessment_ids = [response.json()["id"] for response in responses]
    assert assessment_ids[0] == assessment_ids[1]
    async with context["session_factory"]() as session:
        stored = list(
            (
                await session.scalars(
                    select(AssessmentRun).where(
                        AssessmentRun.requested_by_user_id
                        == context["owner_id"]
                    )
                )
            ).all()
        )
        audits = list(
            (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type == "assessment.requested",
                        AuditEvent.actor_user_id == context["owner_id"],
                    )
                )
            ).all()
        )
    assert len(stored) == 1
    assert len(audits) == 1


@pytest.mark.asyncio
async def test_idempotency_key_cannot_be_reused_for_another_website(
    assessment_context,
) -> None:
    context = assessment_context
    application = _application(context)
    headers = {"Idempotency-Key": "assessment-reuse-request-001"}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        first = await client.post(
            "/api/v1/assessments",
            json={
                "website_id": str(context["verified_website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
            headers=headers,
        )
        conflicting = await client.post(
            "/api/v1/assessments",
            json={
                "website_id": str(context["unverified_website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
            headers=headers,
        )

    assert first.status_code == 202
    assert conflicting.status_code == 409


@pytest.mark.asyncio
async def test_original_requester_retains_history_after_ownership_transfer(
    assessment_context,
) -> None:
    context = assessment_context
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        created = await client.post(
            "/api/v1/assessments",
            json={
                "website_id": str(context["verified_website_id"]),
                "scope": "tls",
                "authorization_confirmed": True,
            },
            headers={"Idempotency-Key": "assessment-transfer-request-001"},
        )
        assessment_id = created.json()["id"]

        async with context["session_factory"]() as session:
            await session.execute(
                update(Website)
                .where(Website.id == context["verified_website_id"])
                .values(owner_user_id=context["other_id"])
            )
            await session.commit()

        requester_status = await client.get(
            f"/api/v1/assessments/{assessment_id}"
        )
        requester_list = await client.get("/api/v1/assessments")

        async def get_new_owner() -> User:
            return context["other_user"]

        application.dependency_overrides[get_current_user] = get_new_owner
        new_owner_status = await client.get(
            f"/api/v1/assessments/{assessment_id}"
        )
        new_owner_list = await client.get("/api/v1/assessments")

    assert created.status_code == 202
    assert requester_status.status_code == 200
    assert requester_list.json()[0]["id"] == assessment_id
    assert new_owner_status.status_code == 404
    assert new_owner_list.json() == []


@pytest.mark.asyncio
async def test_finding_evidence_cannot_cross_assessment_runs(
    assessment_context,
) -> None:
    context = assessment_context
    now = datetime.now(timezone.utc)
    first_run = AssessmentRun(
        website_id=context["verified_website_id"],
        requested_by_user_id=context["owner_id"],
        scope="tls",
        status="queued",
        authorization_confirmed_at=now,
        authorization_policy_version=ASSESSMENT_AUTHORIZATION_POLICY_VERSION,
    )
    second_run = AssessmentRun(
        website_id=context["verified_website_id"],
        requested_by_user_id=context["owner_id"],
        scope="tls",
        status="queued",
        authorization_confirmed_at=now,
        authorization_policy_version=ASSESSMENT_AUTHORIZATION_POLICY_VERSION,
    )
    async with context["session_factory"]() as session:
        session.add_all([first_run, second_run])
        await session.flush()
        observation = AssessmentObservation(
            assessment_id=first_run.id,
            observation_type="tls_certificate",
            observed_at=now,
            evidence={"fingerprint": "a" * 64},
        )
        finding = AssessmentFinding(
            assessment_id=second_run.id,
            category="post_quantum_risk",
            code="example",
            severity="info",
            confidence=Decimal("0.500"),
            title="Example",
            description="Example finding used to test evidence integrity.",
            rationale="Test evidence-link integrity.",
            recommendation="No action.",
        )
        session.add_all([observation, finding])
        await session.flush()
        session.add(
            AssessmentFindingEvidence(
                assessment_id=first_run.id,
                finding_id=finding.id,
                observation_id=observation.id,
            )
        )
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()


@pytest.mark.asyncio
async def test_assessment_evidence_digest_mismatch_is_rejected(
    assessment_context,
) -> None:
    context = assessment_context
    now = datetime.now(timezone.utc)
    run = AssessmentRun(
        website_id=context["verified_website_id"],
        requested_by_user_id=context["owner_id"],
        scope="tls",
        status="queued",
        authorization_confirmed_at=now,
        authorization_policy_version=ASSESSMENT_AUTHORIZATION_POLICY_VERSION,
    )
    async with context["session_factory"]() as session:
        session.add(run)
        await session.flush()
        observation = AssessmentObservation(
            assessment_id=run.id,
            observation_type="tls_certificate",
            observed_at=now,
            evidence={"fingerprint": "a" * 64},
        )
        observation.evidence_sha256 = "0" * 64
        session.add(observation)
        with pytest.raises(ValueError, match="digest does not match"):
            await session.flush()
        await session.rollback()


@pytest.mark.asyncio
async def test_database_enforces_assessment_hash_and_evidence_constraints(
    assessment_context,
) -> None:
    context = assessment_context
    now = datetime.now(timezone.utc)
    run = AssessmentRun(
        id=uuid4(),
        website_id=context["verified_website_id"],
        requested_by_user_id=context["owner_id"],
        idempotency_key_hash="a" * 64,
        scope="tls",
        status="queued",
        authorization_confirmed_at=now,
        authorization_policy_version=ASSESSMENT_AUTHORIZATION_POLICY_VERSION,
    )
    observation = AssessmentObservation(
        assessment_id=run.id,
        observation_type="tls_certificate",
        observed_at=now,
        evidence={"fingerprint": "a" * 64},
    )
    async with context["session_factory"]() as session:
        session.add(run)
        await session.flush()
        session.add(observation)
        await session.commit()

    invalid_hashes = ("A" * 64, "a" * 63, "g" * 64, "a" * 65)
    for invalid_hash in invalid_hashes:
        async with context["session_factory"]() as session:
            with pytest.raises((DataError, IntegrityError)):
                await session.execute(
                    update(AssessmentRun)
                    .where(AssessmentRun.id == run.id)
                    .values(idempotency_key_hash=invalid_hash)
                )
            await session.rollback()

    for invalid_digest in ("A" * 64, "a" * 63, "g" * 64, "a" * 65):
        async with context["session_factory"]() as session:
            with pytest.raises((DataError, IntegrityError)):
                await session.execute(
                    update(AssessmentObservation)
                    .where(AssessmentObservation.id == observation.id)
                    .values(evidence_sha256=invalid_digest)
                )
            await session.rollback()

    deeply_nested: object = "leaf"
    for _ in range(34):
        deeply_nested = {"child": deeply_nested}
    invalid_evidence = (
        [],
        {"payload": "x" * 16_384},
        {"payload": deeply_nested},
    )
    for index, evidence in enumerate(invalid_evidence):
        async with context["session_factory"]() as session:
            with pytest.raises(IntegrityError):
                await session.execute(
                    text(
                        "INSERT INTO assessment_observations "
                        "(id, assessment_id, observation_type, observed_at, "
                        "evidence, evidence_sha256) "
                        "VALUES (:id, :assessment_id, :observation_type, "
                        ":observed_at, CAST(:evidence AS JSON), :digest)"
                    ),
                    {
                        "id": uuid4(),
                        "assessment_id": run.id,
                        "observation_type": f"invalid-evidence-{index}",
                        "observed_at": now,
                        "evidence": json.dumps(
                            evidence,
                            separators=(",", ":"),
                            ensure_ascii=False,
                        ),
                        "digest": "b" * 64,
                    },
                )
            await session.rollback()

    async with context["session_factory"]() as session:
        stored_run = await session.get(AssessmentRun, run.id)
        stored_observation = await session.get(
            AssessmentObservation, observation.id
        )
    assert stored_run is not None
    assert stored_run.idempotency_key_hash == "a" * 64
    assert stored_observation is not None
    assert stored_observation.evidence == {"fingerprint": "a" * 64}


class _FakeTLSInspector:
    def __init__(self, probe: TLSProbeResult, before_return=None) -> None:
        self._probe = probe
        self._before_return = before_return
        self.hostnames: list[str] = []

    async def scan(self, hostname: str) -> tuple[TLSProbeResult, ...]:
        self.hostnames.append(hostname)
        if self._before_return is not None:
            await self._before_return()
        return (self._probe,)


def _successful_tls_probe() -> TLSProbeResult:
    return TLSProbeResult(
        address="8.8.8.8",
        attempted_tls_version="TLSv1.3",
        observed_at=datetime.now(timezone.utc),
        handshake_succeeded=True,
        negotiated_tls_version="TLSv1.3",
        cipher_suite={
            "name": "TLS_AES_128_GCM_SHA256",
            "protocol": "TLSv1.3",
            "secret_bits": 128,
        },
        connection_time_ms=12.5,
        handshake_time_ms=33.75,
        certificate_verified=True,
        certificate_hostname_matches=True,
    )


async def _create_queued_assessment(context) -> AssessmentRun:
    assessment = AssessmentRun(
        website_id=context["verified_website_id"],
        requested_by_user_id=context["owner_id"],
        scope="tls",
        status="queued",
        authorization_confirmed_at=datetime.now(timezone.utc),
        authorization_policy_version=ASSESSMENT_AUTHORIZATION_POLICY_VERSION,
    )
    async with context["session_factory"]() as session:
        session.add(assessment)
        await session.commit()
        return assessment


async def _claim_assessment(context, assessment_id: UUID) -> UUID:
    lease_token = uuid4()
    async with context["session_factory"]() as session:
        await session.execute(
            update(AssessmentRun)
            .where(AssessmentRun.id == assessment_id)
            .values(
                status="running",
                worker_id="assessment-test-worker",
                lease_token=lease_token,
                lease_expires_at=datetime.now(timezone.utc) + timedelta(minutes=2),
            )
        )
        await session.commit()
    return lease_token


def _worker_settings(**overrides) -> AssessmentWorkerSettings:
    values = {
        "postgres_password": "disposable-test-only",
        "lease_duration_seconds": 30,
        "heartbeat_interval_seconds": 5,
        "max_attempts": 3,
        "retry_base_seconds": 1,
        "retry_max_seconds": 5,
    }
    values.update(overrides)
    return AssessmentWorkerSettings(**values)


def _make_assessment_worker(
    context,
    inspector=None,
    *,
    worker_id: str = "assessment-test-worker",
    **settings_overrides,
) -> AssessmentWorker:
    return AssessmentWorker(
        context["session_factory"],
        _worker_settings(**settings_overrides),
        inspector=inspector,
        worker_id=worker_id,
    )


@pytest.mark.asyncio
async def test_tls_scan_returns_observations_without_persisting_them(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    lease_token = await _claim_assessment(context, assessment.id)
    inspector = _FakeTLSInspector(_successful_tls_probe())

    async with context["session_factory"]() as session:
        observations = await TLSAssessmentService(
            session, inspector
        ).scan_claimed_assessment(
            assessment.id, lease_token
        )
    async with context["session_factory"]() as session:
        website = await session.get(Website, context["verified_website_id"])

    assert website is not None
    assert inspector.hostnames == [website.domain]
    assert [observation.observation_type for observation in observations] == [
        "tls_handshake",
        "tls_cipher_suite",
    ]
    async with context["session_factory"]() as session:
        stored = list(
            (
                await session.scalars(
                    select(AssessmentObservation).where(
                        AssessmentObservation.assessment_id == assessment.id
                    )
                )
            ).all()
        )
    assert stored == []
    assert observations[0].evidence["peer_ip_address"] == "8.8.8.8"
    assert observations[0].evidence["handshake_succeeded"] is True
    assert observations[1].evidence["cipher_suite"]["name"] == "TLS_AES_128_GCM_SHA256"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "eligibility_change",
    ("ownership_transfer", "unverified", "requester_inactive"),
)
async def test_tls_scan_rechecks_current_website_eligibility(
    assessment_context, eligibility_change: str
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    lease_token = await _claim_assessment(context, assessment.id)
    async with context["session_factory"]() as session:
        if eligibility_change == "ownership_transfer":
            await session.execute(
                update(Website)
                .where(Website.id == context["verified_website_id"])
                .values(owner_user_id=context["other_id"])
            )
        elif eligibility_change == "unverified":
            await session.execute(
                update(Website)
                .where(Website.id == context["verified_website_id"])
                .values(verified_at=None)
            )
        else:
            await session.execute(
                update(User)
                .where(User.id == context["owner_id"])
                .values(status="suspended")
            )
        await session.commit()

    inspector = _FakeTLSInspector(_successful_tls_probe())
    async with context["session_factory"]() as session:
        with pytest.raises(AssessmentNotEligibleError):
            await TLSAssessmentService(
                session, inspector
            ).scan_claimed_assessment(
                assessment.id, lease_token
            )
    assert inspector.hostnames == []


@pytest.mark.asyncio
async def test_tls_scan_does_not_persist_after_ownership_changes_during_scan(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    lease_token = await _claim_assessment(context, assessment.id)

    async def transfer_ownership_during_scan() -> None:
        async with context["session_factory"]() as concurrent_session:
            await concurrent_session.execute(
                update(Website)
                .where(Website.id == context["verified_website_id"])
                .values(owner_user_id=context["other_id"])
            )
            await concurrent_session.commit()

    inspector = _FakeTLSInspector(
        _successful_tls_probe(),
        before_return=transfer_ownership_during_scan,
    )
    async with context["session_factory"]() as session:
        observations = await TLSAssessmentService(
            session, inspector
        ).scan_claimed_assessment(
            assessment.id, lease_token
        )

    async with context["session_factory"]() as session:
        stored = list(
            (
                await session.scalars(
                    select(AssessmentObservation).where(
                        AssessmentObservation.assessment_id == assessment.id
                    )
                )
            ).all()
        )
    assert observations
    assert stored == []


@pytest.mark.asyncio
async def test_competing_workers_claim_an_assessment_once(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    first_worker = _make_assessment_worker(context, worker_id="worker-one")
    second_worker = _make_assessment_worker(context, worker_id="worker-two")

    first, second = await asyncio.gather(
        first_worker.claim_next(),
        second_worker.claim_next(),
    )
    claims = [claim for claim in (first, second) if claim is not None]

    assert len(claims) == 1
    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
        claim_events = list(
            (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type == "assessment.worker_claimed",
                        AuditEvent.event_data["assessment_id"].as_string()
                        == str(assessment.id),
                    )
                )
            ).all()
        )
    assert stored is not None
    assert stored.status == "running"
    assert stored.attempt_count == 1
    assert stored.lease_token == claims[0].lease_token
    assert len(claim_events) == 1


@pytest.mark.asyncio
async def test_heartbeat_extends_the_current_lease(assessment_context) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    worker = _make_assessment_worker(context)
    claim = await worker.claim_next()
    assert claim is not None

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
        assert stored is not None
        expiry_before = stored.lease_expires_at

    await worker.heartbeat(claim)

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
    assert stored is not None
    assert stored.lease_token == claim.lease_token
    assert stored.lease_expires_at > expiry_before


@pytest.mark.asyncio
async def test_expired_lease_recovery_fences_stale_worker(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    first_worker = _make_assessment_worker(context, worker_id="worker-one")
    second_worker = _make_assessment_worker(context, worker_id="worker-two")
    old_claim = await first_worker.claim_next()
    assert old_claim is not None

    async with context["session_factory"]() as session:
        await session.execute(
            update(AssessmentRun)
            .where(AssessmentRun.id == assessment.id)
            .values(
                lease_expires_at=datetime.now(timezone.utc)
                - timedelta(seconds=1)
            )
        )
        await session.commit()

    new_claim = await second_worker.claim_next()
    assert new_claim is not None
    assert new_claim.lease_token != old_claim.lease_token
    assert new_claim.attempt_count == old_claim.attempt_count + 1

    observations = build_tls_observations(
        assessment.id,
        "stale.example.org",
        (_successful_tls_probe(),),
    )
    with pytest.raises(AssessmentLeaseLostError):
        await first_worker.heartbeat(old_claim)
    with pytest.raises(AssessmentLeaseLostError):
        await first_worker._complete_claim(old_claim, observations)
    await first_worker._record_failure(
        old_claim, DNSResolutionError("synthetic stale attempt")
    )

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
        persisted_observations = list(
            (
                await session.scalars(
                    select(AssessmentObservation).where(
                        AssessmentObservation.assessment_id == assessment.id
                    )
                )
            ).all()
        )
    assert stored is not None
    assert stored.status == "running"
    assert stored.lease_token == new_claim.lease_token
    assert stored.attempt_count == new_claim.attempt_count
    assert persisted_observations == []


@pytest.mark.asyncio
async def test_worker_persists_retry_schedule_and_waits_until_due(
    assessment_context,
) -> None:
    class _FailingInspector:
        def __init__(self) -> None:
            self.hostnames: list[str] = []

        async def scan(self, hostname: str):
            self.hostnames.append(hostname)
            raise DNSResolutionError("synthetic temporary DNS failure")

    context = assessment_context
    assessment = await _create_queued_assessment(context)
    inspector = _FailingInspector()
    worker = _make_assessment_worker(context, inspector)

    assert await worker.run_once()

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
        assert stored is not None
        assert stored.status == "queued"
        assert stored.attempt_count == 1
        assert stored.failure_code == "dns_resolution_failed"
        assert stored.lease_token is None
        retry_at = stored.next_attempt_at
    assert retry_at > datetime.now(timezone.utc)
    assert len(inspector.hostnames) == 1
    assert await worker.claim_next() is None

    async with context["session_factory"]() as session:
        await session.execute(
            update(AssessmentRun)
            .where(AssessmentRun.id == assessment.id)
            .values(
                next_attempt_at=datetime.now(timezone.utc)
                - timedelta(seconds=1)
            )
        )
        await session.commit()
    second_claim = await worker.claim_next()
    assert second_claim is not None
    assert second_claim.attempt_count == 2


@pytest.mark.asyncio
async def test_worker_marks_retryable_failure_terminal_at_attempt_limit(
    assessment_context,
) -> None:
    class _FailingInspector:
        async def scan(self, hostname: str):
            raise DNSResolutionError("synthetic temporary DNS failure")

    context = assessment_context
    assessment = await _create_queued_assessment(context)
    worker = _make_assessment_worker(
        context,
        _FailingInspector(),
        max_attempts=1,
    )

    assert await worker.run_once()

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
    assert stored is not None
    assert stored.status == "failed"
    assert stored.attempt_count == 1
    assert stored.failure_code == "attempts_exhausted"


@pytest.mark.asyncio
async def test_worker_fails_when_requester_is_suspended_before_scan(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    async with context["session_factory"]() as session:
        await session.execute(
            update(User)
            .where(User.id == context["owner_id"])
            .values(status="suspended")
        )
        await session.commit()
    inspector = _FakeTLSInspector(_successful_tls_probe())
    worker = _make_assessment_worker(context, inspector)

    assert await worker.run_once()

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
    assert stored is not None
    assert stored.status == "failed"
    assert stored.failure_code == "authorization_revoked"
    assert inspector.hostnames == []


@pytest.mark.asyncio
async def test_worker_discards_results_after_ownership_transfer_during_scan(
    assessment_context,
) -> None:
    context = assessment_context

    async def transfer_ownership() -> None:
        async with context["session_factory"]() as session:
            await session.execute(
                update(Website)
                .where(Website.id == context["verified_website_id"])
                .values(owner_user_id=context["other_id"])
            )
            await session.commit()

    assessment = await _create_queued_assessment(context)
    inspector = _FakeTLSInspector(
        _successful_tls_probe(),
        before_return=transfer_ownership,
    )
    worker = _make_assessment_worker(context, inspector)

    assert await worker.run_once()

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
        observations = list(
            (
                await session.scalars(
                    select(AssessmentObservation).where(
                        AssessmentObservation.assessment_id == assessment.id
                    )
                )
            ).all()
        )
        findings = list(
            (
                await session.scalars(
                    select(AssessmentFinding).where(
                        AssessmentFinding.assessment_id == assessment.id
                    )
                )
            ).all()
        )
    assert stored is not None
    assert stored.status == "failed"
    assert stored.failure_code == "authorization_revoked"
    assert observations == []
    assert findings == []


@pytest.mark.asyncio
async def test_worker_rolls_back_observations_when_analysis_fails(
    assessment_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    worker = _make_assessment_worker(
        context,
        _FakeTLSInspector(_successful_tls_probe()),
    )

    async def fail_analysis(session, assessment_id):
        raise SQLAlchemyError("synthetic analysis failure")

    monkeypatch.setattr(
        assessment_worker_module,
        "generate_findings_for_assessment",
        fail_analysis,
    )
    assert await worker.run_once()

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
        observations = list(
            (
                await session.scalars(
                    select(AssessmentObservation).where(
                        AssessmentObservation.assessment_id == assessment.id
                    )
                )
            ).all()
        )
        findings = list(
            (
                await session.scalars(
                    select(AssessmentFinding).where(
                        AssessmentFinding.assessment_id == assessment.id
                    )
                )
            ).all()
        )
    assert stored is not None
    assert stored.status == "queued"
    assert stored.failure_code == "database_error"
    assert observations == []
    assert findings == []


@pytest.mark.asyncio
async def test_worker_result_persistence_is_idempotent(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    successful_probe = _successful_tls_probe()
    weak_probe = TLSProbeResult(
        address=successful_probe.address,
        attempted_tls_version="TLSv1.2",
        observed_at=successful_probe.observed_at,
        handshake_succeeded=True,
        negotiated_tls_version="TLSv1.2",
        cipher_suite={
            "name": "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            "protocol": "TLSv1.2",
            "secret_bits": 112,
        },
        connection_time_ms=successful_probe.connection_time_ms,
        handshake_time_ms=successful_probe.handshake_time_ms,
        certificate_verified=True,
        certificate_hostname_matches=True,
    )
    worker = _make_assessment_worker(
        context,
        _FakeTLSInspector(weak_probe),
    )
    claim = await worker.claim_next()
    assert claim is not None
    observations = await worker._scan_with_heartbeats(claim)

    await worker._complete_claim(claim, observations)
    with pytest.raises(AssessmentLeaseLostError):
        await worker._complete_claim(claim, observations)

    async with context["session_factory"]() as session:
        stored = await session.get(AssessmentRun, assessment.id)
        persisted_observations = list(
            (
                await session.scalars(
                    select(AssessmentObservation).where(
                        AssessmentObservation.assessment_id == assessment.id
                    )
                )
            ).all()
        )
        findings = list(
            (
                await session.scalars(
                    select(AssessmentFinding).where(
                        AssessmentFinding.assessment_id == assessment.id
                    )
                )
            ).all()
        )
        evidence_links = list(
            (
                await session.scalars(
                    select(AssessmentFindingEvidence).where(
                        AssessmentFindingEvidence.assessment_id == assessment.id
                    )
                )
            ).all()
        )
        completion_events = list(
            (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type == "assessment.completed",
                        AuditEvent.event_data["assessment_id"].as_string()
                        == str(assessment.id),
                    )
                )
            ).all()
        )
    assert stored is not None
    assert stored.status == "completed"
    assert stored.lease_token is None
    assert len(persisted_observations) == 2
    assert len(findings) == 2
    assert len(evidence_links) == 2
    assert len(completion_events) == 1


async def _create_completed_assessment_with_report_evidence(context) -> AssessmentRun:
    now = datetime.now(timezone.utc)
    assessment = AssessmentRun(
        website_id=context["verified_website_id"],
        requested_by_user_id=context["owner_id"],
        scope="tls",
        status="completed",
        authorization_confirmed_at=now,
        authorization_policy_version=ASSESSMENT_AUTHORIZATION_POLICY_VERSION,
        started_at=now,
        completed_at=now,
    )
    observations = [
        AssessmentObservation(
            assessment_id=assessment.id,
            observation_type="tls_handshake",
            observed_at=now,
            evidence={
                "source": "tls_socket_handshake",
                "peer_ip_address": "8.8.8.8",
                "attempted_tls_version": "TLSv1.2",
                "handshake_succeeded": True,
                "negotiated_tls_version": "TLSv1.2",
                "certificate_verified": False,
                "certificate_hostname_matches": False,
                "diagnostic_handshake_succeeded": True,
            },
        ),
        AssessmentObservation(
            assessment_id=assessment.id,
            observation_type="tls_cipher_suite",
            observed_at=now,
            evidence={
                "source": "tls_socket_handshake",
                "negotiated_tls_version": "TLSv1.2",
                "cipher_suite": {"name": "ECDHE-RSA-AES128-GCM-SHA256"},
                "inventory_complete": False,
            },
        ),
        AssessmentObservation(
            assessment_id=assessment.id,
            observation_type="tls_certificate",
            observed_at=now,
            evidence={
                "source": "tls_socket_handshake",
                "certificate_verified": False,
                "hostname_matches": False,
                "certificate": {
                    "sha256_fingerprint": "ef" * 32,
                    "not_valid_before": (
                        now - timedelta(days=30)
                    ).isoformat(),
                    "not_valid_after": (now - timedelta(days=1)).isoformat(),
                    "valid_at_observation": False,
                    "public_key_algorithm": "RSA",
                    "public_key_size_bits": 2048,
                    "signature_algorithm_oid": "1.2.840.113549.1.1.5",
                    "signature_hash_algorithm": "sha1",
                    "key_usage": ["digital_signature"],
                },
            },
        ),
    ]
    async with context["session_factory"]() as session:
        session.add(assessment)
        await session.flush()
        for observation in observations:
            observation.assessment_id = assessment.id
        session.add_all(observations)
        await session.commit()
        return assessment


async def _assessment_report_state(context, assessment_id: UUID):
    async with context["session_factory"]() as session:
        findings = list(
            (
                await session.execute(
                    select(
                        AssessmentFinding.id,
                        AssessmentFinding.code,
                        AssessmentFinding.description,
                        AssessmentFinding.rationale,
                        AssessmentFinding.recommendation,
                    ).where(AssessmentFinding.assessment_id == assessment_id)
                )
            ).all()
        )
        observations = list(
            (
                await session.execute(
                    select(
                        AssessmentObservation.id,
                        AssessmentObservation.evidence_sha256,
                        AssessmentObservation.evidence,
                    ).where(
                        AssessmentObservation.assessment_id == assessment_id
                    )
                )
            ).all()
        )
        evidence_links = list(
            (
                await session.execute(
                    select(
                        AssessmentFindingEvidence.finding_id,
                        AssessmentFindingEvidence.observation_id,
                    ).where(
                        AssessmentFindingEvidence.assessment_id == assessment_id
                    )
                )
            ).all()
        )
        audit_events = list(
            (
                await session.execute(
                    select(AuditEvent.id, AuditEvent.event_data).where(
                        AuditEvent.event_type == "assessment.analysis_generated",
                        AuditEvent.event_data["assessment_id"].as_string()
                        == str(assessment_id),
                    )
                )
            ).all()
        )
    return findings, observations, evidence_links, audit_events


@pytest.mark.asyncio
async def test_completed_report_is_authorized_traceable_and_read_only(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    async with context["session_factory"]() as session:
        generated = await generate_findings_for_assessment(
            session, assessment.id
        )
        await session.commit()
    assert generated
    state_before = await _assessment_report_state(context, assessment.id)
    application = _application(context)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        first = await client.get(
            f"/api/v1/assessments/{assessment.id}/report"
        )
        second = await client.get(
            f"/api/v1/assessments/{assessment.id}/report"
        )

    assert first.status_code == 200
    report = first.json()
    assert report["summary"]["status"] == "completed"
    assert report["cbom"]["schema_id"] == "pqc-guard-cbom"
    assert report["cbom"]["inventory_complete"] is False
    assert report["post_quantum_risks"]
    assert report["conventional_findings"]
    finding_ids = {
        finding["id"]
        for finding in (
            report["post_quantum_risks"] + report["conventional_findings"]
        )
    }
    assert finding_ids
    assert all(
        finding["evidence"]
        and finding["description"]
        and finding["technical_rationale"]
        and all(
            len(evidence["evidence_sha256"]) == 64
            for evidence in finding["evidence"]
        )
        for finding in (
            report["post_quantum_risks"] + report["conventional_findings"]
        )
    )
    assert second.status_code == 200
    assert {
        finding["code"]
        for finding in second.json()["post_quantum_risks"]
        + second.json()["conventional_findings"]
    } == {
        finding["code"]
        for finding in report["post_quantum_risks"]
        + report["conventional_findings"]
    }

    state_after = await _assessment_report_state(context, assessment.id)
    persisted_findings, _, evidence_links, audit_events = state_after
    assert state_after == state_before
    assert len(persisted_findings) == len(finding_ids)
    assert evidence_links
    assert len(audit_events) == 1


@pytest.mark.asyncio
async def test_report_rejects_incomplete_unowned_and_cross_requester_assessments(
    assessment_context,
) -> None:
    context = assessment_context
    incomplete = await _create_queued_assessment(context)
    completed = await _create_completed_assessment_with_report_evidence(context)
    async with context["session_factory"]() as session:
        await generate_findings_for_assessment(session, completed.id)
        await session.commit()
    async with context["session_factory"]() as session:
        await session.execute(
            update(Website)
            .where(Website.id == context["verified_website_id"])
            .values(owner_user_id=context["other_id"])
        )
        await session.commit()
    application = _application(context)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        incomplete_response = await client.get(
            f"/api/v1/assessments/{incomplete.id}/report"
        )
        requester_response = await client.get(
            f"/api/v1/assessments/{completed.id}/report"
        )

    async def get_other_requester():
        return context["other_user"]

    application.dependency_overrides[get_current_user] = get_other_requester
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        cross_user_response = await client.get(
            f"/api/v1/assessments/{completed.id}/report"
        )

    assert incomplete_response.status_code == 404
    assert requester_response.status_code == 404
    assert cross_user_response.status_code == 404


@pytest.mark.asyncio
async def test_concurrent_finding_generation_persists_findings_once(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)

    async def generate():
        async with context["session_factory"]() as session:
            async with session.begin():
                return await generate_findings_for_assessment(
                    session, assessment.id
                )

    first, second = await asyncio.gather(generate(), generate())

    assert bool(first) != bool(second)
    async with context["session_factory"]() as session:
        findings = list(
            (
                await session.scalars(
                    select(AssessmentFinding).where(
                        AssessmentFinding.assessment_id == assessment.id
                    )
                )
            ).all()
        )
        codes = [finding.code for finding in findings]
        events = list(
            (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.target_user_id == context["owner_id"],
                        AuditEvent.event_type == "assessment.analysis_generated",
                        AuditEvent.event_data["assessment_id"].as_string()
                        == str(assessment.id),
                    )
                )
            ).all()
        )
    assert len(codes) == len(set(codes))
    assert len(events) == 1


@pytest.mark.asyncio
async def test_report_generation_failure_rolls_back_findings_and_audit(
    assessment_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)

    async with context["session_factory"]() as session:
        monkeypatch.setattr(
            session,
            "commit",
            AsyncMock(side_effect=SQLAlchemyError("synthetic commit failure")),
        )
        await generate_findings_for_assessment(session, assessment.id)
        with pytest.raises(SQLAlchemyError, match="synthetic commit failure"):
            await session.commit()
        await session.rollback()

    async with context["session_factory"]() as session:
        findings = list(
            (
                await session.scalars(
                    select(AssessmentFinding).where(
                        AssessmentFinding.assessment_id == assessment.id
                    )
                )
            ).all()
        )
        events = list(
            (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.target_user_id == context["owner_id"],
                        AuditEvent.event_type == "assessment.analysis_generated",
                        AuditEvent.event_data["assessment_id"].as_string()
                        == str(assessment.id),
                    )
                )
            ).all()
        )
    assert findings == []
    assert events == []


@pytest.mark.asyncio
async def test_database_rejects_duplicate_assessment_finding_code(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    async with context["session_factory"]() as session:
        generated = await generate_findings_for_assessment(
            session, assessment.id
        )
        await session.commit()
        assert generated
        original = generated[0]
        original_code = original.code
        duplicate = AssessmentFinding(
            assessment_id=original.assessment_id,
            category=original.category,
            code=original.code,
            severity=original.severity,
            confidence=original.confidence,
            title=original.title,
            description=original.description,
            rationale=original.rationale,
            recommendation=original.recommendation,
        )
        session.add(duplicate)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()

    async with context["session_factory"]() as session:
        persisted = list(
            (
                await session.scalars(
                    select(AssessmentFinding).where(
                        AssessmentFinding.assessment_id == assessment.id,
                        AssessmentFinding.code == original_code,
                    )
                )
            ).all()
        )
    assert len(persisted) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("description", ("", "   ", "\t\n"))
async def test_database_rejects_empty_or_whitespace_finding_descriptions(
    assessment_context,
    description: str,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    finding = AssessmentFinding(
        assessment_id=assessment.id,
        category="post_quantum_risk",
        code=f"PQC_EMPTY_DESCRIPTION_{uuid4().hex[:8]}",
        severity="medium",
        confidence=Decimal("0.900"),
        title="Synthetic finding",
        description=description,
        rationale="Synthetic rationale.",
        recommendation="Synthetic recommendation.",
    )
    async with context["session_factory"]() as session:
        session.add(finding)
        with pytest.raises(IntegrityError):
            await session.flush()
        await session.rollback()


def _source_archive(files: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(
        output, "w", compression=zipfile.ZIP_DEFLATED
    ) as archive:
        for path, content in files.items():
            archive.writestr(path, content)
    return output.getvalue()


@pytest.mark.asyncio
async def test_digital_twin_maps_persisted_cbom_and_remains_partial(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
        duplicate = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )

    assert response.status_code == 201
    body = response.json()
    assert body["status"] == "partial"
    assert body["inventory_complete"] is False
    assert body["inputs"] == []
    assert any(component["source_kind"] == "assessment_cbom" for component in body["components"])
    assert any(
        component["public_key_algorithm"] == "RSA"
        and component["key_size_bits"] == 2048
        for component in body["components"]
    )
    assert all(
        evidence["observation_id"]
        for component in body["components"]
        if component["source_kind"] == "assessment_cbom"
        for evidence in component["evidence"]["observations"]
    )
    assert duplicate.status_code == 409


@pytest.mark.asyncio
async def test_digital_twin_source_input_persists_metadata_not_raw_content(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)
    secret_marker = "SOURCE_SECRET_MARKER_NOT_FOR_STORAGE"
    archive = _source_archive(
        {
            "package.json": json.dumps(
                {
                    "name": "sample-application",
                    "dependencies": {"cryptography": "^1.2.3"},
                }
            ).encode(),
            "src/app.py": f"# {secret_marker}\n".encode(),
        }
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        created = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
        twin_id = created.json()["id"]
        missing_consent = await client.post(
            f"/api/v1/digital-twins/{twin_id}/inputs",
            content=archive,
            headers={
                "Content-Type": "application/zip",
                "X-Input-Filename": "project.zip",
            },
        )
        uploaded = await client.post(
            f"/api/v1/digital-twins/{twin_id}/inputs",
            content=archive,
            headers={
                "Content-Type": "application/zip",
                "X-Input-Filename": "project.zip",
                "X-Source-Input-Authorization": "confirmed",
            },
        )
        retrieved = await client.get(f"/api/v1/digital-twins/{twin_id}")

    assert created.status_code == 201
    assert missing_consent.status_code == 422
    assert uploaded.status_code == 200
    assert retrieved.status_code == 200
    body = uploaded.json()
    assert body["status"] == "partial"
    assert body["version"] == 2
    assert len(body["inputs"]) == 1
    assert body["inputs"][0]["file_count"] == 2
    assert any(
        component["component_type"] == "software_dependency"
        and component["name"] == "cryptography"
        and component["algorithm"] is None
        and component["cryptographic_role"] is None
        for component in body["components"]
    )
    assert any(
        dependency["relationship_type"] == "declared_dependency"
        for dependency in body["dependencies"]
    )
    assert secret_marker not in uploaded.text
    assert secret_marker not in retrieved.text

    async with context["session_factory"]() as session:
        stored_inputs = list(
            (
                await session.scalars(
                    select(DigitalTwinInput).where(
                        DigitalTwinInput.twin_id == UUID(twin_id)
                    )
                )
            ).all()
        )
        stored_components = list(
            (
                await session.scalars(
                    select(DigitalTwinComponent).where(
                        DigitalTwinComponent.twin_id == UUID(twin_id),
                        DigitalTwinComponent.component_type
                        == "software_dependency",
                    )
                )
            ).all()
        )
        stored_dependencies = list(
            (
                await session.scalars(
                    select(DigitalTwinDependency).where(
                        DigitalTwinDependency.twin_id == UUID(twin_id)
                    )
                )
            ).all()
        )
    assert len(stored_inputs) == 1
    assert not hasattr(stored_inputs[0], "content")
    assert len(stored_components) == 1
    assert len(stored_dependencies) == 1


@pytest.mark.asyncio
async def test_digital_twin_access_is_revoked_after_ownership_transfer(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        created = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
    twin_id = created.json()["id"]

    async with context["session_factory"]() as session:
        await session.execute(
            update(Website)
            .where(Website.id == context["verified_website_id"])
            .values(owner_user_id=context["other_id"])
        )
        await session.commit()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        former_owner_response = await client.get(
            f"/api/v1/digital-twins/{twin_id}"
        )

    async def get_new_owner() -> User:
        return context["other_user"]

    application.dependency_overrides[get_current_user] = get_new_owner
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        new_owner_response = await client.get(
            f"/api/v1/digital-twins/{twin_id}"
        )

    assert created.status_code == 201
    assert former_owner_response.status_code == 404
    assert new_owner_response.status_code == 404


@pytest.mark.asyncio
async def test_digital_twin_requires_completed_assessment_and_explicit_consent(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_queued_assessment(context)
    application = _application(context)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        incomplete = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
        missing_consent = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": False},
        )

    assert incomplete.status_code == 409
    assert missing_consent.status_code == 422


@pytest.mark.asyncio
async def test_digital_twin_creation_denies_suspended_requester(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)
    async with context["session_factory"]() as session:
        await session.execute(
            update(User)
            .where(User.id == context["owner_id"])
            .values(status="suspended")
        )
        await session.commit()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )

    assert response.status_code == 404


@pytest.mark.asyncio
async def test_benchmark_api_lists_profiles_runs_cancel_and_enforces_owner_access(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        created_twin = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
        twin_id = created_twin.json()["id"]
        listed_twins = await client.get("/api/v1/digital-twins")
        profiles = await client.get("/api/v1/digital-twins/benchmark-profiles")
        requested = await client.post(
            f"/api/v1/digital-twins/{twin_id}/benchmark-executions",
            json={
                "profile_id": "ecdh-p256-v1",
                "execution_authorization_confirmed": True,
            },
        )
        execution_id = requested.json()["id"]
        status_response = await client.get(
            f"/api/v1/digital-twins/{twin_id}/benchmark-executions/{execution_id}"
        )
        cancelled = await client.post(
            f"/api/v1/digital-twins/{twin_id}/benchmark-executions/"
            f"{execution_id}/cancel"
        )

    assert created_twin.status_code == 201
    assert listed_twins.status_code == 200
    assert len(listed_twins.json()) == 1
    assert profiles.status_code == 200
    assert {profile["id"] for profile in profiles.json()} == set(
        ALL_BENCHMARK_PROFILES
    )
    assert requested.status_code == 202
    assert requested.json()["status"] == "queued"
    assert status_response.status_code == 200
    assert status_response.json()["measurements"] == []
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"

    async def get_other_user() -> User:
        return context["other_user"]

    application.dependency_overrides[get_current_user] = get_other_user
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        forbidden = await client.get(
            f"/api/v1/digital-twins/{twin_id}/benchmark-executions/{execution_id}"
        )
    assert forbidden.status_code == 404


@pytest.mark.asyncio
async def test_pqc_simulation_persists_jobs_recommendations_and_enforces_ownership(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        twin_response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
        twin_id = twin_response.json()["id"]
        missing_consent = await client.post(
            f"/api/v1/digital-twins/{twin_id}/pqc-simulations",
            json={"simulation_authorization_confirmed": False},
        )
        started = await client.post(
            f"/api/v1/digital-twins/{twin_id}/pqc-simulations",
            json={"simulation_authorization_confirmed": True},
        )
        run_id = started.json()["id"]
        duplicate = await client.post(
            f"/api/v1/digital-twins/{twin_id}/pqc-simulations",
            json={"simulation_authorization_confirmed": True},
        )
        listed = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-simulations"
        )

    assert twin_response.status_code == 201
    assert missing_consent.status_code == 422
    assert started.status_code == 202
    assert started.json()["status"] == "queued"
    assert len(started.json()["benchmark_executions"]) == (
        len(CLASSICAL_PROFILES) + len(PQC_BENCHMARK_PROFILES)
    )
    assert duplicate.status_code == 409
    assert listed.status_code == 200 and len(listed.json()) == 1
    assert started.json()["recommendations"]
    assert all(
        rec["supported_by_evidence"]
        for rec in started.json()["recommendations"]
        if rec["original_role"] == "key_establishment"
    )
    async with context["session_factory"]() as session:
        run = await session.get(DigitalTwinPqcSimulationRun, UUID(run_id))
        children = list(
            (
                await session.scalars(
                    select(DigitalTwinBenchmarkExecution).where(
                        DigitalTwinBenchmarkExecution.simulation_run_id
                        == UUID(run_id)
                    )
                )
            ).all()
        )
        recommendations = list(
            (
                await session.scalars(
                    select(DigitalTwinPqcMigrationRecommendation).where(
                        DigitalTwinPqcMigrationRecommendation.simulation_run_id
                        == UUID(run_id)
                    )
                )
            ).all()
        )
    assert run is not None
    assert run.authorization_policy_version == SIMULATION_AUTHORIZATION_POLICY_VERSION
    assert len(children) == len(CLASSICAL_PROFILES) + len(PQC_BENCHMARK_PROFILES)
    assert len(recommendations) == len(started.json()["recommendations"])

    recommendation = next(
        item
        for item in started.json()["recommendations"]
        if item["supported_by_evidence"]
        and item["component_id"] is not None
        and item["proposed_algorithm"] is not None
        and item["parameter_set"] is not None
    )
    package_path = (
        f"/api/v1/digital-twins/{twin_id}/pqc-simulations/{run_id}"
        "/migration-packages"
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        not_ready = await client.post(
            package_path,
            json={
                "owner_approval_confirmed": True,
                "recommendation_ids": [recommendation["id"]],
            },
        )
    assert not_ready.status_code == 409

    async with context["session_factory"]() as session:
        await session.execute(
            update(DigitalTwinPqcSimulationRun)
            .where(DigitalTwinPqcSimulationRun.id == UUID(run_id))
            .values(status="completed", completed_at=datetime.now(timezone.utc))
        )
        session.add(
            DigitalTwinPqcImpactReport(
                id=uuid4(),
                simulation_run_id=UUID(run_id),
                twin_id=UUID(twin_id),
                report_version="1.0",
                findings={"comparison_count": 0, "limitations": ["synthetic test"]},
            )
        )
        await session.commit()

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        missing_approval = await client.post(
            package_path,
            json={
                "owner_approval_confirmed": False,
                "recommendation_ids": [recommendation["id"]],
            },
        )
        approved_package, repeated_package = await asyncio.gather(
            *(
                client.post(
                    package_path,
                    json={
                        "owner_approval_confirmed": True,
                        "recommendation_ids": [recommendation["id"]],
                    },
                )
                for _ in range(2)
            )
        )
        package_id = approved_package.json()["id"]
        package_detail = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-migration-packages/{package_id}"
        )
        package_list = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-migration-packages"
        )

    assert missing_approval.status_code == 422
    assert approved_package.status_code == 201
    assert repeated_package.status_code == 201
    package_body = approved_package.json()
    assert package_body["id"] == repeated_package.json()["id"]
    assert package_body["manifest_sha256"]
    assert package_body["change_set"][0]["recommendation_id"] == recommendation["id"]
    assert package_body["change_set"][0]["target_algorithm"] == recommendation[
        "proposed_algorithm"
    ]
    assert package_body["execution_status"] == "not_configured"
    assert package_body["backup_status"] == "not_created"
    assert package_body["rollback_status"] == "unavailable"
    assert package_detail.status_code == 200
    assert package_list.status_code == 200
    assert len(package_list.json()) == 1
    async with context["session_factory"]() as session:
        persisted_package = await session.get(
            DigitalTwinPqcMigrationPackage, UUID(package_id)
        )
        package_events = list(
            (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type
                        == "digital_twin.pqc_migration_package_approved",
                        AuditEvent.target_user_id == context["owner_id"],
                    )
                )
            ).all()
        )
    assert persisted_package is not None
    assert persisted_package.manifest_sha256 == package_body["manifest_sha256"]
    assert len(package_events) == 1
    async with context["session_factory"]() as session:
        with pytest.raises(IntegrityError):
            await session.execute(
                update(DigitalTwinPqcMigrationPackage)
                .where(DigitalTwinPqcMigrationPackage.id == UUID(package_id))
                .values(package_version="tampered")
            )
        await session.rollback()

    async def get_other_user() -> User:
        return context["other_user"]

    async def get_original_owner() -> User:
        return context["owner"]

    application.dependency_overrides[get_current_user] = get_other_user
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        cross_user = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-simulations/{run_id}"
        )
        cross_user_package = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-migration-packages/{package_id}"
        )
    assert cross_user.status_code == 404
    assert cross_user_package.status_code == 404

    async with context["session_factory"]() as session:
        await session.execute(
            update(User)
            .where(User.id == context["owner_id"])
            .values(status="suspended")
        )
        await session.commit()

    application.dependency_overrides[get_current_user] = get_original_owner
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        suspended_owner_package = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-migration-packages/{package_id}"
        )
    assert suspended_owner_package.status_code == 404

    async with context["session_factory"]() as session:
        await session.execute(
            update(User)
            .where(User.id == context["owner_id"])
            .values(status="active")
        )
        await session.commit()

    async with context["session_factory"]() as session:
        await session.execute(
            update(Website)
            .where(Website.id == context["verified_website_id"])
            .values(owner_user_id=context["other_id"])
        )
        await session.commit()

    application.dependency_overrides[get_current_user] = get_original_owner
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        former_owner = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-simulations/{run_id}"
        )
        former_owner_package = await client.get(
            f"/api/v1/digital-twins/{twin_id}/pqc-migration-packages/{package_id}"
        )
    assert former_owner.status_code == 404
    assert former_owner_package.status_code == 404


@pytest.mark.asyncio
async def test_benchmark_supervisor_fences_stale_results_and_revalidates_ownership(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        twin_response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
    twin_id = UUID(twin_response.json()["id"])
    owner_id = context["owner_id"]

    settings = BenchmarkSupervisorSettings(postgres_password="test-only-secret")
    first_supervisor = BenchmarkSupervisor(
        context["session_factory"], settings, worker_id="benchmark-worker-1"
    )
    second_supervisor = BenchmarkSupervisor(
        context["session_factory"], settings, worker_id="benchmark-worker-2"
    )
    async with context["session_factory"]() as session:
        execution_id = await create_benchmark_execution(
            session,
            twin_id,
            owner_id,
            "ecdh-p256-v1",
            [],
            True,
        )

    first_claim = await first_supervisor.claim_next()
    assert first_claim is not None
    async with context["session_factory"]() as session:
        await session.execute(
            update(DigitalTwinBenchmarkExecution)
            .where(DigitalTwinBenchmarkExecution.id == execution_id)
            .values(lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
        )
        await session.commit()
    second_claim = await second_supervisor.claim_next()
    assert second_claim is not None
    assert second_claim.lease_token != first_claim.lease_token
    with pytest.raises(BenchmarkLeaseLostError):
        await first_supervisor.heartbeat(first_claim)

    profile = get_benchmark_profile("ecdh-p256-v1")
    assert profile is not None
    measured = _validate_runner_result(
        run_operation("ecdh-p256-v1", "establish"),
        profile=profile,
        operation_key="establish",
    )
    async with context["session_factory"]() as session:
        execution = await session.get(DigitalTwinBenchmarkExecution, execution_id)
        assert execution is not None
        parameters = dict(execution.parameters)
    with pytest.raises(BenchmarkLeaseLostError):
        await first_supervisor._complete_claim(
            first_claim,
            "ecdh-p256-v1",
            parameters,
            [measured],
            measured["environment"],
            "sha256:" + "a" * 64,
        )

    await second_supervisor._complete_claim(
        second_claim,
        "ecdh-p256-v1",
        parameters,
        [measured],
        measured["environment"],
        "sha256:" + "a" * 64,
    )
    with pytest.raises(BenchmarkLeaseLostError):
        await second_supervisor._complete_claim(
            second_claim,
            "ecdh-p256-v1",
            parameters,
            [measured],
            measured["environment"],
            "sha256:" + "a" * 64,
        )
    async with context["session_factory"]() as session:
        persisted = await session.scalar(
            select(DigitalTwinBenchmarkExecution).where(
                DigitalTwinBenchmarkExecution.id == execution_id
            )
        )
        measurements = list(
            (
                await session.scalars(
                    select(DigitalTwinBenchmarkMeasurement).where(
                        DigitalTwinBenchmarkMeasurement.execution_id == execution_id
                    )
                )
            ).all()
        )
    assert persisted is not None and persisted.status == "completed"
    assert len(measurements) == 1
    assert measurements[0].metrics["successful_operations"] == 30

    async with context["session_factory"]() as session:
        revoked_execution_id = await create_benchmark_execution(
            session,
            twin_id,
            owner_id,
            "ecdh-p256-v1",
            [],
            True,
        )
    revoked_claim = await first_supervisor.claim_next()
    assert revoked_claim is not None
    assert revoked_claim.execution_id == revoked_execution_id
    async with context["session_factory"]() as session:
        await session.execute(
            update(Website)
            .where(Website.id == context["verified_website_id"])
            .values(owner_user_id=context["other_id"])
        )
        await session.commit()
        revoked = await session.get(
            DigitalTwinBenchmarkExecution, revoked_execution_id
        )
        assert revoked is not None
        revoked_parameters = dict(revoked.parameters)
    await first_supervisor._complete_claim(
        revoked_claim,
        "ecdh-p256-v1",
        revoked_parameters,
        [measured],
        measured["environment"],
        "sha256:" + "a" * 64,
    )
    async with context["session_factory"]() as session:
        revoked = await session.get(
            DigitalTwinBenchmarkExecution, revoked_execution_id
        )
        revoked_measurements = list(
            (
                await session.scalars(
                    select(DigitalTwinBenchmarkMeasurement).where(
                        DigitalTwinBenchmarkMeasurement.execution_id
                        == revoked_execution_id
                    )
                )
            ).all()
        )
    assert revoked is not None
    assert revoked.status == "failed"
    assert revoked.failure_code == "authorization_revoked"
    assert revoked_measurements == []


@pytest.mark.asyncio
async def test_benchmark_supervisor_fences_stale_cancellation(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        twin_response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
    twin_id = UUID(twin_response.json()["id"])
    settings = BenchmarkSupervisorSettings(postgres_password="test-only-secret")
    first_supervisor = BenchmarkSupervisor(
        context["session_factory"], settings, worker_id="benchmark-worker-1"
    )
    second_supervisor = BenchmarkSupervisor(
        context["session_factory"], settings, worker_id="benchmark-worker-2"
    )
    async with context["session_factory"]() as session:
        execution_id = await create_benchmark_execution(
            session,
            twin_id,
            context["owner_id"],
            "ecdh-p256-v1",
            [],
            True,
        )

    first_claim = await first_supervisor.claim_next()
    assert first_claim is not None
    async with context["session_factory"]() as session:
        await session.execute(
            update(DigitalTwinBenchmarkExecution)
            .where(DigitalTwinBenchmarkExecution.id == execution_id)
            .values(
                status="cancelling",
                lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
            )
        )
        await session.commit()

    with pytest.raises(BenchmarkLeaseLostError):
        await first_supervisor._finish_cancelled(first_claim)

    recovered_claim = await second_supervisor.claim_next()
    assert recovered_claim is not None
    assert recovered_claim.cancellation_recovery
    with pytest.raises(BenchmarkLeaseLostError):
        await first_supervisor._finish_cancelled(first_claim)

    await second_supervisor._finish_cancelled(recovered_claim)
    async with context["session_factory"]() as session:
        execution = await session.get(
            DigitalTwinBenchmarkExecution, execution_id
        )
    assert execution is not None and execution.status == "cancelled"


@pytest.mark.asyncio
async def test_benchmark_results_are_discarded_after_requester_suspension(
    assessment_context,
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        twin_response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
    twin_id = UUID(twin_response.json()["id"])
    settings = BenchmarkSupervisorSettings(postgres_password="test-only-secret")
    supervisor = BenchmarkSupervisor(
        context["session_factory"], settings, worker_id="benchmark-worker"
    )
    async with context["session_factory"]() as session:
        execution_id = await create_benchmark_execution(
            session,
            twin_id,
            context["owner_id"],
            "ecdh-p256-v1",
            [],
            True,
        )
    claim = await supervisor.claim_next()
    assert claim is not None
    profile = get_benchmark_profile("ecdh-p256-v1")
    assert profile is not None
    measured = _validate_runner_result(
        run_operation("ecdh-p256-v1", "establish"),
        profile=profile,
        operation_key="establish",
    )
    async with context["session_factory"]() as session:
        execution = await session.get(
            DigitalTwinBenchmarkExecution, execution_id
        )
        assert execution is not None
        parameters = dict(execution.parameters)
        await session.execute(
            update(User)
            .where(User.id == context["owner_id"])
            .values(status="suspended")
        )
        await session.commit()

    await supervisor._complete_claim(
        claim,
        "ecdh-p256-v1",
        parameters,
        [measured],
        measured["environment"],
        "sha256:" + "a" * 64,
    )
    async with context["session_factory"]() as session:
        execution = await session.get(
            DigitalTwinBenchmarkExecution, execution_id
        )
        measurements = list(
            (
                await session.scalars(
                    select(DigitalTwinBenchmarkMeasurement).where(
                        DigitalTwinBenchmarkMeasurement.execution_id == execution_id
                    )
                )
            ).all()
        )
    assert execution is not None
    assert execution.status == "failed"
    assert execution.failure_code == "authorization_revoked"
    assert measurements == []


@pytest.mark.asyncio
async def test_exhausted_benchmark_claim_cleans_stale_containers(
    assessment_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        twin_response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
    twin_id = UUID(twin_response.json()["id"])
    settings = BenchmarkSupervisorSettings(postgres_password="test-only-secret")
    supervisor = BenchmarkSupervisor(
        context["session_factory"], settings, worker_id="benchmark-worker"
    )
    async with context["session_factory"]() as session:
        execution_id = await create_benchmark_execution(
            session,
            twin_id,
            context["owner_id"],
            "ecdh-p256-v1",
            [],
            True,
        )
        await session.execute(
            update(DigitalTwinBenchmarkExecution)
            .where(DigitalTwinBenchmarkExecution.id == execution_id)
            .values(
                status="running",
                worker_id="crashed-worker",
                lease_token=uuid4(),
                lease_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
                attempt_count=3,
            )
        )
        await session.commit()

    claim = await supervisor.claim_next()
    assert claim is not None and claim.cleanup_only
    assert claim.attempt_count == 3
    cleanup = AsyncMock()
    monkeypatch.setattr(
        "app.workers.digital_twin_benchmark_supervisor._remove_execution_containers",
        cleanup,
    )
    await supervisor._run_claim(claim)
    cleanup.assert_awaited_once_with(execution_id)

    async with context["session_factory"]() as session:
        execution = await session.get(
            DigitalTwinBenchmarkExecution, execution_id
        )
    assert execution is not None
    assert execution.status == "failed"
    assert execution.failure_code == "attempts_exhausted"


@pytest.mark.asyncio
@pytest.mark.skipif(
    os.environ.get("TEST_DOCKER_BENCHMARKS") != "1",
    reason="set TEST_DOCKER_BENCHMARKS=1 with the trusted runner image built",
)
@pytest.mark.parametrize(
    ("profile_id", "expected_operations"),
    [
        (
            "ml-kem-512-v1",
            {"key_generation", "encapsulation", "decapsulation"},
        ),
        (
            "ml-dsa-44-v1",
            {"key_generation", "sign", "verify"},
        ),
    ],
)
async def test_supervisor_runs_real_benchmark_in_restricted_container(
    assessment_context,
    profile_id: str,
    expected_operations: set[str],
) -> None:
    context = assessment_context
    assessment = await _create_completed_assessment_with_report_evidence(context)
    application = _application(context)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=application),
        base_url="http://test",
    ) as client:
        twin_response = await client.post(
            f"/api/v1/assessments/{assessment.id}/digital-twin",
            json={"source_authorization_confirmed": True},
        )
    twin_id = UUID(twin_response.json()["id"])
    async with context["session_factory"]() as session:
        execution_id = await create_benchmark_execution(
            session,
            twin_id,
            context["owner_id"],
            profile_id,
            [],
            True,
        )

    supervisor = BenchmarkSupervisor(
        context["session_factory"],
        BenchmarkSupervisorSettings(postgres_password="test-only-secret"),
        worker_id="docker-integration-test",
    )
    assert await supervisor.run_once()

    async with context["session_factory"]() as session:
        execution = await session.get(
            DigitalTwinBenchmarkExecution, execution_id
        )
        measurements = list(
            (
                await session.scalars(
                    select(DigitalTwinBenchmarkMeasurement).where(
                        DigitalTwinBenchmarkMeasurement.execution_id == execution_id
                    )
                )
            ).all()
        )
    assert execution is not None and execution.status == "completed"
    assert execution.runner_image_digest is not None
    assert execution.environment["network"] == "none"
    assert execution.environment["published_ports"] == []
    assert execution.environment["mounts"] == []
    runtime = execution.environment["runtime"]
    assert runtime["effective_uid"] == 10001
    assert runtime["root_filesystem_writable"] is False
    assert {measurement.operation_key for measurement in measurements} == (
        expected_operations
    )
    assert all(
        measurement.metrics["successful_operations"] == 30
        and measurement.metrics["failed_operations"] == 0
        for measurement in measurements
    )

    remaining = await asyncio.create_subprocess_exec(
        "docker",
        "container",
        "ls",
        "--all",
        "--quiet",
        "--filter",
        f"label=pqcguard.execution_id={execution_id.hex}",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    output, _ = await remaining.communicate()
    assert remaining.returncode == 0
    assert output.strip() == b""
