import asyncio
import os
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import create_async_engine

from app.models.assessment import AssessmentRun
from app.models.identity import User
from app.models.website import Website


def _migration_config(database_url: str) -> Config:
    backend_dir = Path(__file__).resolve().parents[2]
    config = Config(str(backend_dir / "alembic.ini"))
    config.set_main_option("script_location", str(backend_dir / "alembic"))
    config.set_main_option("sqlalchemy.url", database_url)
    return config


def test_iam_migration_upgrade_downgrade_upgrade(tmp_path: Path) -> None:
    config = _migration_config(f"sqlite:///{tmp_path / 'iam-migrations.db'}")

    script = ScriptDirectory.from_config(config)
    assert script.get_heads() == ["0014_local_lab_assessments"]

    command.upgrade(config, "head")
    command.upgrade(config, "head")
    command.downgrade(config, "base")
    command.upgrade(config, "head")
    with create_engine(config.get_main_option("sqlalchemy.url")).connect() as connection:
        state = connection.execute(
            text(
                "SELECT id, consumed FROM administrator_recovery_state"
            )
        ).one()
        table_names = set(inspect(connection).get_table_names())
    assert state == (1, False)
    assert {"local_lab_targets", "local_lab_assessments"} <= table_names


def test_worker_retry_migration_backfills_and_reapplies(
    tmp_path: Path,
) -> None:
    database_url = f"sqlite:///{tmp_path / 'worker-retry-migration.db'}"
    config = _migration_config(database_url)
    command.upgrade(config, "0007_finding_integrity")
    assessment_id = uuid4().hex
    created_at = "2026-12-17 01:02:03"

    with create_engine(database_url).connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        connection.execute(
            text(
                "INSERT INTO assessment_runs "
                "(id, website_id, requested_by_user_id, scope, status, "
                "authorization_confirmed_at, authorization_policy_version, "
                "cbom_schema_version, attempt_count, created_at, updated_at) "
                "VALUES (:id, :website_id, :requester_id, 'tls', 'queued', "
                ":confirmed_at, 'tls-assessment-v1', 1, 0, :created_at, "
                ":created_at)"
            ),
            {
                "id": assessment_id,
                "website_id": uuid4().hex,
                "requester_id": uuid4().hex,
                "confirmed_at": created_at,
                "created_at": created_at,
            },
        )
        connection.commit()

    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        row = connection.execute(
            text(
                "SELECT next_attempt_at, lease_token FROM assessment_runs "
                "WHERE id = :id"
            ),
            {"id": assessment_id},
        ).one()
        assert row.next_attempt_at == created_at
        assert row.lease_token is None
        indexes = {
            index["name"] for index in inspect(connection).get_indexes("assessment_runs")
        }
        assert "ix_assessment_runs_queue_due" in indexes
        assert "ix_assessment_runs_lease_expiry" in indexes
        constraints = {
            constraint["name"]
            for constraint in inspect(connection).get_unique_constraints(
                "assessment_runs"
            )
        }
        assert "uq_assessment_runs_lease_token" in constraints

        lease_token = uuid4().hex
        connection.execute(
            text(
                "UPDATE assessment_runs SET lease_token = :token WHERE id = :id"
            ),
            {"token": lease_token, "id": assessment_id},
        )
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "INSERT INTO assessment_runs "
                    "(id, website_id, requested_by_user_id, scope, status, "
                    "authorization_confirmed_at, authorization_policy_version, "
                    "cbom_schema_version, attempt_count, lease_token) "
                    "VALUES (:id, :website_id, :requester_id, 'tls', 'queued', "
                    ":confirmed_at, 'tls-assessment-v1', 1, 0, :lease_token)"
                ),
                {
                    "id": uuid4().hex,
                    "website_id": uuid4().hex,
                    "requester_id": uuid4().hex,
                    "confirmed_at": created_at,
                    "lease_token": lease_token,
                },
            )
        connection.rollback()

    command.downgrade(config, "0007_finding_integrity")
    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        row = connection.execute(
            text(
                "SELECT next_attempt_at, lease_token FROM assessment_runs "
                "WHERE id = :id"
            ),
            {"id": assessment_id},
        ).one()
        assert row.next_attempt_at == created_at
        assert row.lease_token is None


def test_digital_twin_migration_downgrade_and_reapplies(
    tmp_path: Path,
) -> None:
    database_url = f"sqlite:///{tmp_path / 'digital-twin-migration.db'}"
    config = _migration_config(database_url)

    command.upgrade(config, "0009_digital_twin_foundation")
    with create_engine(database_url).connect() as connection:
        tables = set(inspect(connection).get_table_names())
    assert {
        "digital_twins",
        "digital_twin_inputs",
        "digital_twin_components",
        "digital_twin_dependencies",
    } <= tables
    assert not {
        "digital_twin_benchmark_executions",
        "digital_twin_benchmark_measurements",
    } & tables

    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        tables = set(inspect(connection).get_table_names())
    assert {
        "digital_twin_benchmark_executions",
        "digital_twin_benchmark_measurements",
    } <= tables
    command.downgrade(config, "0009_digital_twin_foundation")
    with create_engine(database_url).connect() as connection:
        tables = set(inspect(connection).get_table_names())
    assert {
        "digital_twins",
        "digital_twin_inputs",
        "digital_twin_components",
        "digital_twin_dependencies",
    } <= tables
    assert not {
        "digital_twin_benchmark_executions",
        "digital_twin_benchmark_measurements",
        "digital_twin_pqc_simulation_runs",
    } & tables
    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        tables = set(inspect(connection).get_table_names())
    assert {
        "digital_twin_benchmark_executions",
        "digital_twin_benchmark_measurements",
        "digital_twin_pqc_simulation_runs",
    } <= tables


def test_pqc_simulation_migration_upgrade_downgrade_reupgrade(
    tmp_path: Path,
) -> None:
    database_url = f"sqlite:///{tmp_path / 'pqc-simulation-migration.db'}"
    config = _migration_config(database_url)

    command.upgrade(config, "0010_digital_twin_benchmarks")
    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        tables = set(inspect(connection).get_table_names())
        benchmark_columns = {
            column["name"]
            for column in inspect(connection).get_columns(
                "digital_twin_benchmark_executions"
            )
        }
    assert {
        "digital_twin_pqc_simulation_runs",
        "digital_twin_pqc_recommendations",
        "digital_twin_pqc_benchmark_comparisons",
        "digital_twin_pqc_impact_reports",
    } <= tables
    assert "simulation_run_id" in benchmark_columns

    command.downgrade(config, "0010_digital_twin_benchmarks")
    with create_engine(database_url).connect() as connection:
        tables = set(inspect(connection).get_table_names())
        benchmark_columns = {
            column["name"]
            for column in inspect(connection).get_columns(
                "digital_twin_benchmark_executions"
            )
        }
    assert not {
        "digital_twin_pqc_simulation_runs",
        "digital_twin_pqc_recommendations",
        "digital_twin_pqc_benchmark_comparisons",
        "digital_twin_pqc_impact_reports",
    } & tables
    assert "simulation_run_id" not in benchmark_columns

    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        assert inspect(connection).has_table("digital_twin_pqc_simulation_runs")
        benchmark_columns = {
            column["name"]
            for column in inspect(connection).get_columns(
                "digital_twin_benchmark_executions"
            )
        }
    assert "simulation_run_id" in benchmark_columns


def test_pqc_migration_package_upgrade_downgrade_reupgrade(
    tmp_path: Path,
) -> None:
    database_url = f"sqlite:///{tmp_path / 'pqc-migration-package.db'}"
    config = _migration_config(database_url)

    command.upgrade(config, "0011_pqc_migration_simulations")
    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        inspector = inspect(connection)
        assert inspector.has_table("digital_twin_pqc_migration_packages")
        columns = {
            column["name"]
            for column in inspector.get_columns(
                "digital_twin_pqc_migration_packages"
            )
        }
        assert {
            "approved_by_user_id",
            "change_set",
            "evidence_snapshot",
            "manifest_sha256",
        } <= columns
        assert "uq_digital_twin_migration_package_manifest" in {
            constraint["name"]
            for constraint in inspector.get_unique_constraints(
                "digital_twin_pqc_migration_packages"
            )
        }
        trigger = connection.execute(
            text(
                "SELECT name FROM sqlite_master WHERE type = 'trigger' "
                "AND name = 'trg_digital_twin_migration_package_immutable'"
            )
        ).scalar_one()
        assert trigger == "trg_digital_twin_migration_package_immutable"

    command.downgrade(config, "0011_pqc_migration_simulations")
    with create_engine(database_url).connect() as connection:
        assert not inspect(connection).has_table(
            "digital_twin_pqc_migration_packages"
        )

    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        assert inspect(connection).has_table(
            "digital_twin_pqc_migration_packages"
        )


def test_finding_description_migration_backfills_and_reapplies(
    tmp_path: Path,
) -> None:
    database_path = tmp_path / "finding-description-migration.db"
    database_url = f"sqlite:///{database_path}"
    config = _migration_config(database_url)
    command.upgrade(config, "0005_assessment_db_constraints")

    with create_engine(database_url).connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        connection.execute(
            text(
                "INSERT INTO assessment_findings "
                "(id, assessment_id, category, code, severity, confidence, "
                "title, rationale, recommendation) "
                "VALUES (:id, :assessment_id, :category, :code, :severity, "
                ":confidence, :title, :rationale, :recommendation)"
            ),
            {
                "id": uuid4().hex,
                "assessment_id": uuid4().hex,
                "category": "post_quantum_risk",
                "code": "PQC_TEST",
                "severity": "medium",
                "confidence": 0.9,
                "title": "Synthetic migration test",
                "rationale": "Existing technical rationale.",
                "recommendation": "Synthetic recommendation.",
            },
        )
        connection.commit()

    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        row = connection.execute(
            text(
                "SELECT description, rationale FROM assessment_findings "
                "WHERE code = 'PQC_TEST'"
            )
        ).one()
        assert row.description == row.rationale == "Existing technical rationale."

    command.downgrade(config, "0005_assessment_db_constraints")
    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        row = connection.execute(
            text(
                "SELECT description, rationale FROM assessment_findings "
                "WHERE code = 'PQC_TEST'"
            )
        ).one()
        assert row.description == row.rationale == "Existing technical rationale."
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "INSERT INTO assessment_findings "
                    "(id, assessment_id, category, code, severity, confidence, "
                    "title, rationale, recommendation) "
                    "VALUES (:id, :assessment_id, :category, :code, :severity, "
                    ":confidence, :title, :rationale, :recommendation)"
                ),
                {
                    "id": uuid4().hex,
                    "assessment_id": uuid4().hex,
                    "category": "post_quantum_risk",
                    "code": "PQC_MISSING_DESCRIPTION",
                    "severity": "medium",
                    "confidence": 0.9,
                    "title": "Synthetic migration constraint test",
                    "rationale": "Description is required.",
                    "recommendation": "No action.",
                },
            )
        connection.rollback()


def test_finding_integrity_migration_preserves_data_and_reapplies(
    tmp_path: Path,
) -> None:
    database_url = f"sqlite:///{tmp_path / 'finding-integrity-migration.db'}"
    config = _migration_config(database_url)
    command.upgrade(config, "0006_finding_descriptions")
    finding_id = uuid4().hex
    assessment_id = uuid4().hex

    with create_engine(database_url).connect() as connection:
        connection.execute(
            text(
                "INSERT INTO assessment_findings "
                "(id, assessment_id, category, code, severity, confidence, "
                "title, description, rationale, recommendation) "
                "VALUES (:id, :assessment_id, :category, :code, :severity, "
                ":confidence, :title, :description, :rationale, :recommendation)"
            ),
            {
                "id": finding_id,
                "assessment_id": assessment_id,
                "category": "post_quantum_risk",
                "code": "PQC_MIGRATION_TEST",
                "severity": "medium",
                "confidence": 0.9,
                "title": "Finding summary",
                "description": " \t ",
                "rationale": "Existing technical rationale.",
                "recommendation": "Synthetic recommendation.",
            },
        )
        connection.commit()

    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        row = connection.execute(
            text(
                "SELECT description FROM assessment_findings WHERE id = :id"
            ),
            {"id": finding_id},
        ).one()
        assert row.description == "Finding summary"
        with pytest.raises(IntegrityError):
            connection.execute(
                text(
                    "INSERT INTO assessment_findings "
                    "(id, assessment_id, category, code, severity, confidence, "
                    "title, description, rationale, recommendation) "
                    "VALUES (:id, :assessment_id, :category, :code, :severity, "
                    ":confidence, :title, :description, :rationale, :recommendation)"
                ),
                {
                    "id": uuid4().hex,
                    "assessment_id": assessment_id,
                    "category": "post_quantum_risk",
                    "code": "PQC_MIGRATION_TEST",
                    "severity": "medium",
                    "confidence": 0.9,
                    "title": "Duplicate finding",
                    "description": "Valid summary.",
                    "rationale": "Duplicate code for this run.",
                    "recommendation": "No action.",
                },
            )
        connection.rollback()
        for blank_description in ("", "   ", "\t\n"):
            with pytest.raises(IntegrityError):
                connection.execute(
                    text(
                        "INSERT INTO assessment_findings "
                        "(id, assessment_id, category, code, severity, confidence, "
                        "title, description, rationale, recommendation) "
                        "VALUES (:id, :assessment_id, :category, :code, :severity, "
                        ":confidence, :title, :description, :rationale, :recommendation)"
                    ),
                    {
                        "id": uuid4().hex,
                        "assessment_id": assessment_id,
                        "category": "post_quantum_risk",
                        "code": f"PQC_BLANK_{uuid4().hex[:8]}",
                        "severity": "medium",
                        "confidence": 0.9,
                        "title": "Finding summary",
                        "description": blank_description,
                        "rationale": "Technical rationale.",
                        "recommendation": "No action.",
                    },
                )
            connection.rollback()

    command.downgrade(config, "0006_finding_descriptions")
    command.upgrade(config, "head")
    with create_engine(database_url).connect() as connection:
        row = connection.execute(
            text(
                "SELECT description FROM assessment_findings WHERE id = :id"
            ),
            {"id": finding_id},
        ).one()
        assert row.description == "Finding summary"


@pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"),
    reason="TEST_DATABASE_URL must point to a dedicated PostgreSQL test database",
)
def test_postgresql_iam_migration_upgrade_downgrade_upgrade() -> None:
    database_url = os.environ["TEST_DATABASE_URL"]
    database_name = urlparse(database_url).path.lstrip("/").split("?", 1)[0]
    if not database_name.endswith("_test"):
        pytest.fail("TEST_DATABASE_URL must use a database name ending in '_test'")

    config = _migration_config(database_url)
    command.upgrade(config, "head")
    command.downgrade(config, "base")
    command.upgrade(config, "head")


@pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL"),
    reason="TEST_DATABASE_URL must point to a dedicated PostgreSQL test database",
)
def test_postgresql_idempotency_hash_survives_downgrade_and_reupgrade() -> None:
    database_url = os.environ["TEST_DATABASE_URL"]
    database_name = urlparse(database_url).path.lstrip("/").split("?", 1)[0]
    if not database_name.endswith("_test") or database_name == "pqc_guard":
        pytest.fail("TEST_DATABASE_URL must use a disposable database ending in '_test'")

    config = _migration_config(database_url)
    command.downgrade(config, "base")
    command.upgrade(config, "head")

    user_id, website_id, assessment_id = uuid4(), uuid4(), uuid4()
    idempotency_hash = "b" * 64

    async def seed_assessment() -> None:
        engine = create_async_engine(database_url)
        async with engine.begin() as connection:
            await connection.execute(
                User.__table__.insert().values(
                    id=user_id,
                    email=f"migration-{user_id}@example.org",
                    password_hash="test-only-not-a-credential",
                    role_id="member",
                    status="active",
                )
            )
            await connection.execute(
                Website.__table__.insert().values(
                    id=website_id,
                    owner_user_id=user_id,
                    domain=f"migration-{website_id}.example.org",
                    scheme="https",
                )
            )
            await connection.execute(
                AssessmentRun.__table__.insert().values(
                    id=assessment_id,
                    website_id=website_id,
                    requested_by_user_id=user_id,
                    idempotency_key_hash=idempotency_hash,
                    scope="tls",
                    status="queued",
                    authorization_confirmed_at=datetime.now(timezone.utc),
                    authorization_policy_version="tls-assessment-v1",
                )
            )
        await engine.dispose()

    async def verify_archive() -> None:
        engine = create_async_engine(database_url)
        async with engine.connect() as connection:
            row = (
                await connection.execute(
                    text(
                        "SELECT requested_by_user_id, idempotency_key_hash "
                        "FROM assessment_idempotency_archive "
                        "WHERE assessment_id = :assessment_id"
                    ),
                    {"assessment_id": assessment_id},
                )
            ).mappings().one()
            assert row["requested_by_user_id"] == user_id
            assert row["idempotency_key_hash"] == idempotency_hash
        await engine.dispose()

    async def verify_restored_hash() -> None:
        engine = create_async_engine(database_url)
        async with engine.connect() as connection:
            restored_hash = await connection.scalar(
                select(AssessmentRun.idempotency_key_hash).where(
                    AssessmentRun.id == assessment_id
                )
            )
            archive_exists = await connection.run_sync(
                lambda sync_connection: inspect(sync_connection).has_table(
                    "assessment_idempotency_archive"
                )
            )
            assert restored_hash == idempotency_hash
            assert not archive_exists
        await engine.dispose()

    try:
        asyncio.run(seed_assessment())
        command.downgrade(config, "0003_cryptographic_assessments")
        asyncio.run(verify_archive())
        command.upgrade(config, "head")
        asyncio.run(verify_restored_hash())
    finally:
        command.downgrade(config, "base")
        command.upgrade(config, "head")
