import asyncio
import os
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models.audit import AuditEvent
from app.models.identity import (
    AdministratorBootstrapState,
    AdministratorRecoveryState,
    User,
)
from app.schemas.admin import AdminUserUpdate
from app.services import admin as admin_service
from app.services.admin import LastAdministratorError
from app.services.admin_recovery import (
    AdministratorRecoveryDeniedError,
    recover_pending_administrator,
    recovery_confirmation_phrase,
)
from app.services.bootstrap import (
    BootstrapAlreadyCompleteError,
    bootstrap_initial_administrator,
)


def _postgres_url() -> str:
    value = os.environ.get("TEST_DATABASE_URL")
    if not value:
        pytest.skip("TEST_DATABASE_URL must point to a dedicated PostgreSQL test database")
    database_name = urlparse(value).path.lstrip("/").split("?", 1)[0]
    if not database_name.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL must use a database name ending in '_test'")
    return value


def _upgrade_test_database(database_url: str) -> None:
    backend_dir = Path(__file__).resolve().parents[2]
    config = Config(str(backend_dir / "alembic.ini"))
    config.set_main_option("script_location", str(backend_dir / "alembic"))
    config.set_main_option("sqlalchemy.url", database_url.replace("%", "%%"))
    command.upgrade(config, "head")


async def _reset_test_records(
    session_factory: async_sessionmaker,
) -> None:
    async with session_factory() as session:
        async with session.begin():
            await session.execute(delete(AuditEvent))
            await session.execute(delete(User))
            await session.execute(
                update(AdministratorBootstrapState)
                .where(AdministratorBootstrapState.id == 1)
                .values(consumed=False)
            )
            await session.execute(
                update(AdministratorRecoveryState)
                .where(AdministratorRecoveryState.id == 1)
                .values(consumed=False)
            )


async def _run_bootstrap(
    session_factory: async_sessionmaker, email: str
) -> bool:
    async with session_factory() as session:
        try:
            await bootstrap_initial_administrator(
                session, email, "safe-long-passphrase-for-bootstrap"
            )
        except BootstrapAlreadyCompleteError:
            return False
        return True


@pytest.mark.asyncio
async def test_concurrent_bootstrap_creates_only_one_administrator() -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        await _reset_test_records(session_factory)
        outcomes = await asyncio.gather(
            _run_bootstrap(session_factory, "first-admin@example.com"),
            _run_bootstrap(session_factory, "second-admin@example.com"),
        )

        assert sorted(outcomes) == [False, True]
        async with session_factory() as session:
            admins = await session.scalar(
                select(func.count(User.id)).where(
                    User.role_id == "administrator"
                )
            )
            state = await session.get(AdministratorBootstrapState, 1)
            audit_count = await session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.event_type == "admin.bootstrap_created"
                )
            )
        assert admins == 1
        assert state is not None and state.consumed
        assert audit_count == 1
        async with session_factory() as session:
            async with session.begin():
                await session.execute(
                    update(AdministratorBootstrapState)
                    .where(AdministratorBootstrapState.id == 1)
                    .values(consumed=False)
                )
        async with session_factory() as session:
            with pytest.raises(BootstrapAlreadyCompleteError):
                await bootstrap_initial_administrator(
                    session,
                    "third-admin@example.com",
                    "safe-long-passphrase-for-bootstrap",
                )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_concurrent_admin_changes_preserve_one_active_administrator() -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    first_id, second_id = uuid4(), uuid4()
    try:
        await _reset_test_records(session_factory)
        async with session_factory() as session:
            async with session.begin():
                session.add_all(
                    [
                        User(
                            id=first_id,
                            email="first-admin@example.com",
                            password_hash="not-used-in-this-test",
                            role_id="administrator",
                            status="active",
                        ),
                        User(
                            id=second_id,
                            email="second-admin@example.com",
                            password_hash="not-used-in-this-test",
                            role_id="administrator",
                            status="active",
                        ),
                    ]
                )

        async def suspend(user_id):
            async with session_factory() as session:
                try:
                    await admin_service.update_user(
                        session,
                        actor_user_id=user_id,
                        target_user_id=user_id,
                        changes=AdminUserUpdate(status="suspended"),
                        request_id=None,
                    )
                except LastAdministratorError:
                    return False
                return True

        outcomes = await asyncio.gather(suspend(first_id), suspend(second_id))
        assert sorted(outcomes) == [False, True]

        async with session_factory() as session:
            active_admins = await session.scalar(
                select(func.count(User.id)).where(
                    User.role_id == "administrator",
                    User.status == "active",
                )
            )
            admin_events = await session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.event_type.in_(
                        ["admin.user_updated", "admin.user_update_denied"]
                    )
                )
            )
        assert active_admins == 1
        assert admin_events == 2
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_admin_state_and_audit_write_roll_back_together(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    target_id = uuid4()
    try:
        await _reset_test_records(session_factory)
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    User(
                        id=target_id,
                        email="active-admin@example.com",
                        password_hash="not-used-in-this-test",
                        role_id="administrator",
                        status="active",
                    )
                )

        def fail_audit(*args, **kwargs):
            raise RuntimeError("simulated audit insert failure")

        monkeypatch.setattr(admin_service, "record_audit_event", fail_audit)
        async with session_factory() as session:
            with pytest.raises(RuntimeError, match="simulated audit insert failure"):
                await admin_service.update_user(
                    session,
                    actor_user_id=target_id,
                    target_user_id=target_id,
                    changes=AdminUserUpdate(status="suspended"),
                    request_id=None,
                )

        async with session_factory() as session:
            user = await session.get(User, target_id)
        assert user is not None and user.status == "active"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_failed_logins_are_audited_without_credentials() -> None:
    from app.security.passwords import password_service
    from app.services.auth import AuthenticationService

    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        await _reset_test_records(session_factory)
        password = "correct-long-passphrase"
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    User(
                        email="active-user@example.com",
                        password_hash=await asyncio.to_thread(
                            password_service.hash, password
                        ),
                        role_id="member",
                        status="active",
                    )
                )
        async with session_factory() as session:
            auth = AuthenticationService()
            assert (
                await auth.authenticate(
                    session, "unknown@example.com", "wrong-password", "req-1"
                )
                is None
            )
            assert (
                await auth.authenticate(
                    session, "active-user@example.com", "wrong-password", "req-2"
                )
                is None
            )
            events = (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type == "auth.login_failed"
                    )
                )
            ).all()
        assert len(events) == 2
        assert all(event.actor_user_id is None for event in events)
        assert all(event.event_data == {"reason": "invalid_credentials"} for event in events)
        assert all(password not in str(event.event_data) for event in events)
        assert all("wrong-password" not in str(event.event_data) for event in events)
    finally:
        await engine.dispose()


class _RecordingRecoveryRateLimiter:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, int]] = []

    async def consume(self, category: str, subject: str, limit: int) -> None:
        self.calls.append((category, subject, limit))


async def _attempt_recovery(
    session_factory: async_sessionmaker,
    *,
    email: str,
    credential: str,
    rate_limiter: _RecordingRecoveryRateLimiter,
) -> bool:
    async with session_factory() as session:
        try:
            await recover_pending_administrator(
                session,
                email=email,
                supplied_credential=credential,
                configured_credential="unit-test-recovery-credential-32-bytes",
                confirmation=recovery_confirmation_phrase(email),
                rate_limiter=rate_limiter,
                rate_limit=3,
            )
        except AdministratorRecoveryDeniedError:
            return False
        return True


@pytest.mark.asyncio
async def test_recovery_promotes_only_pending_target_and_is_single_use() -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    admin_id, member_id = uuid4(), uuid4()
    email = "pending-member@example.com"
    recovery_credential = "unit-test-recovery-credential-32-bytes"
    limiter = _RecordingRecoveryRateLimiter()
    try:
        await _reset_test_records(session_factory)
        async with session_factory() as session:
            async with session.begin():
                session.add_all(
                    [
                        User(
                            id=admin_id,
                            email="existing-admin@example.com",
                            password_hash="not-used-in-this-test",
                            role_id="administrator",
                            status="active",
                        ),
                        User(
                            id=member_id,
                            email=email,
                            password_hash="not-used-in-this-test",
                            role_id="member",
                            status="pending",
                        ),
                    ]
                )

        assert await _attempt_recovery(
            session_factory,
            email=email,
            credential=recovery_credential,
            rate_limiter=limiter,
        )
        assert not await _attempt_recovery(
            session_factory,
            email=email,
            credential=recovery_credential,
            rate_limiter=limiter,
        )

        async with session_factory() as session:
            existing_admin = await session.get(User, admin_id)
            promoted_member = await session.get(User, member_id)
            recovery_state = await session.get(AdministratorRecoveryState, 1)
            events = (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type.in_(
                            ["admin.recovery_completed", "admin.recovery_denied"]
                        )
                    )
                )
            ).all()
        assert existing_admin is not None
        assert (existing_admin.role_id, existing_admin.status) == (
            "administrator",
            "active",
        )
        assert promoted_member is not None
        assert (promoted_member.role_id, promoted_member.status) == (
            "administrator",
            "active",
        )
        assert recovery_state is not None and recovery_state.consumed
        assert [event.event_type for event in events].count(
            "admin.recovery_completed"
        ) == 1
        assert limiter.calls == [
            ("admin-recovery-cli", "local-cli", 3),
            ("admin-recovery-cli", "local-cli", 3),
        ]
        assert all(
            recovery_credential not in str(event.event_data)
            and email not in str(event.event_data)
            for event in events
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_concurrent_recovery_attempts_have_one_winner() -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    admin_id, member_id = uuid4(), uuid4()
    email = "pending-member@example.com"
    credential = "unit-test-recovery-credential-32-bytes"
    limiter = _RecordingRecoveryRateLimiter()
    try:
        await _reset_test_records(session_factory)
        async with session_factory() as session:
            async with session.begin():
                session.add_all(
                    [
                        User(
                            id=admin_id,
                            email="existing-admin@example.com",
                            password_hash="not-used-in-this-test",
                            role_id="administrator",
                            status="active",
                        ),
                        User(
                            id=member_id,
                            email=email,
                            password_hash="not-used-in-this-test",
                            role_id="member",
                            status="pending",
                        ),
                    ]
                )

        outcomes = await asyncio.gather(
            _attempt_recovery(
                session_factory,
                email=email,
                credential=credential,
                rate_limiter=limiter,
            ),
            _attempt_recovery(
                session_factory,
                email=email,
                credential=credential,
                rate_limiter=limiter,
            ),
        )

        assert sorted(outcomes) == [False, True]
        async with session_factory() as session:
            existing_admin = await session.get(User, admin_id)
            promoted_member = await session.get(User, member_id)
            completed_count = await session.scalar(
                select(func.count(AuditEvent.id)).where(
                    AuditEvent.event_type == "admin.recovery_completed"
                )
            )
        assert existing_admin is not None
        assert (existing_admin.role_id, existing_admin.status) == (
            "administrator",
            "active",
        )
        assert promoted_member is not None
        assert (promoted_member.role_id, promoted_member.status) == (
            "administrator",
            "active",
        )
        assert completed_count == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_recovery_denials_are_audited_without_credentials() -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    admin_id, member_id = uuid4(), uuid4()
    email = "pending-member@example.com"
    credential = "unit-test-recovery-credential-32-bytes"
    limiter = _RecordingRecoveryRateLimiter()
    try:
        await _reset_test_records(session_factory)
        async with session_factory() as session:
            async with session.begin():
                session.add_all(
                    [
                        User(
                            id=admin_id,
                            email="existing-admin@example.com",
                            password_hash="not-used-in-this-test",
                            role_id="administrator",
                            status="active",
                        ),
                        User(
                            id=member_id,
                            email=email,
                            password_hash="not-used-in-this-test",
                            role_id="member",
                            status="pending",
                        ),
                    ]
                )

        async with session_factory() as session:
            with pytest.raises(AdministratorRecoveryDeniedError):
                await recover_pending_administrator(
                    session,
                    email=email,
                    supplied_credential="incorrect-recovery-credential",
                    configured_credential=credential,
                    confirmation=recovery_confirmation_phrase(email),
                    rate_limiter=limiter,
                    rate_limit=3,
                )
        async with session_factory() as session:
            with pytest.raises(AdministratorRecoveryDeniedError):
                await recover_pending_administrator(
                    session,
                    email=email,
                    supplied_credential=credential,
                    configured_credential=credential,
                    confirmation="PROMOTE different@example.com",
                    rate_limiter=limiter,
                    rate_limit=3,
                )

        async with session_factory() as session:
            member = await session.get(User, member_id)
            events = (
                await session.scalars(
                    select(AuditEvent).where(
                        AuditEvent.event_type == "admin.recovery_denied"
                    )
                )
            ).all()
        assert member is not None
        assert (member.role_id, member.status) == ("member", "pending")
        assert sorted(event.event_data["reason"] for event in events) == [
            "confirmation_mismatch",
            "credential_invalid",
        ]
        assert all(
            credential not in str(event.event_data)
            and "incorrect-recovery-credential" not in str(event.event_data)
            and email not in str(event.event_data)
            for event in events
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_recovery_requires_existing_admin_and_pending_member() -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    admin_id, member_id = uuid4(), uuid4()
    email = "pending-member@example.com"
    credential = "unit-test-recovery-credential-32-bytes"
    limiter = _RecordingRecoveryRateLimiter()
    try:
        await _reset_test_records(session_factory)
        async with session_factory() as session:
            async with session.begin():
                session.add(
                    User(
                        id=member_id,
                        email=email,
                        password_hash="not-used-in-this-test",
                        role_id="member",
                        status="pending",
                    )
                )

        assert not await _attempt_recovery(
            session_factory,
            email=email,
            credential=credential,
            rate_limiter=limiter,
        )

        async with session_factory() as session:
            async with session.begin():
                session.add(
                    User(
                        id=admin_id,
                        email="existing-admin@example.com",
                        password_hash="not-used-in-this-test",
                        role_id="administrator",
                        status="active",
                    )
                )
                await session.execute(
                    update(User)
                    .where(User.id == member_id)
                    .values(status="active")
                )

        assert not await _attempt_recovery(
            session_factory,
            email=email,
            credential=credential,
            rate_limiter=limiter,
        )

        async with session_factory() as session:
            existing_admin = await session.get(User, admin_id)
            member = await session.get(User, member_id)
            recovery_state = await session.get(AdministratorRecoveryState, 1)
        assert existing_admin is not None
        assert (existing_admin.role_id, existing_admin.status) == (
            "administrator",
            "active",
        )
        assert member is not None
        assert (member.role_id, member.status) == ("member", "active")
        assert recovery_state is not None and not recovery_state.consumed
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_recovery_audit_failure_rolls_back_privilege_change(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    database_url = _postgres_url()
    await asyncio.to_thread(_upgrade_test_database, database_url)
    engine = create_async_engine(database_url, isolation_level="READ COMMITTED")
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    admin_id, member_id = uuid4(), uuid4()
    email = "pending-member@example.com"
    limiter = _RecordingRecoveryRateLimiter()
    try:
        await _reset_test_records(session_factory)
        async with session_factory() as session:
            async with session.begin():
                session.add_all(
                    [
                        User(
                            id=admin_id,
                            email="existing-admin@example.com",
                            password_hash="not-used-in-this-test",
                            role_id="administrator",
                            status="active",
                        ),
                        User(
                            id=member_id,
                            email=email,
                            password_hash="not-used-in-this-test",
                            role_id="member",
                            status="pending",
                        ),
                    ]
                )

        def fail_audit(*args, **kwargs):
            if not args and not kwargs:
                raise AssertionError("Audit event arguments are required.")
            raise RuntimeError("simulated audit insert failure")

        monkeypatch.setattr("app.services.admin_recovery.record_audit_event", fail_audit)
        async with session_factory() as session:
            with pytest.raises(RuntimeError, match="simulated audit insert failure"):
                await recover_pending_administrator(
                    session,
                    email=email,
                    supplied_credential="unit-test-recovery-credential-32-bytes",
                    configured_credential="unit-test-recovery-credential-32-bytes",
                    confirmation=recovery_confirmation_phrase(email),
                    rate_limiter=limiter,
                    rate_limit=3,
                )

        async with session_factory() as session:
            existing_admin = await session.get(User, admin_id)
            pending_member = await session.get(User, member_id)
            recovery_state = await session.get(AdministratorRecoveryState, 1)
        assert existing_admin is not None
        assert (existing_admin.role_id, existing_admin.status) == (
            "administrator",
            "active",
        )
        assert pending_member is not None
        assert (pending_member.role_id, pending_member.status) == ("member", "pending")
        assert recovery_state is not None and not recovery_state.consumed
    finally:
        await engine.dispose()
