from unittest.mock import AsyncMock, MagicMock

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy.exc import DBAPIError

from app.services.health import HealthService


def make_database_engine() -> MagicMock:
    engine = MagicMock()
    connection = MagicMock()
    connection.execute = AsyncMock()
    engine.connect.return_value.__aenter__ = AsyncMock(return_value=connection)
    engine.connect.return_value.__aexit__ = AsyncMock(return_value=None)
    return engine


@pytest.mark.asyncio
async def test_health_is_ok_when_dependencies_are_available() -> None:
    redis_manager = MagicMock()
    redis_manager.ping = AsyncMock(return_value=True)

    health = await HealthService(make_database_engine(), redis_manager).get_health()

    assert health.status == "ok"
    assert health.checks == {
        "application": "ok",
        "postgres": "ok",
        "redis": "ok",
    }


@pytest.mark.asyncio
async def test_health_is_degraded_when_redis_is_unavailable() -> None:
    redis_manager = MagicMock()
    redis_manager.ping = AsyncMock(side_effect=RedisConnectionError("unavailable"))

    health = await HealthService(make_database_engine(), redis_manager).get_health()

    assert health.status == "degraded"
    assert health.checks["redis"] == "unavailable"


@pytest.mark.asyncio
async def test_health_is_degraded_when_postgres_is_unavailable() -> None:
    redis_manager = MagicMock()
    redis_manager.ping = AsyncMock(return_value=True)
    engine = make_database_engine()
    engine.connect.return_value.__aenter__ = AsyncMock(
        side_effect=DBAPIError("SELECT 1", {}, Exception("connection refused"))
    )

    health = await HealthService(engine, redis_manager).get_health()

    assert health.status == "degraded"
    assert health.checks["postgres"] == "unavailable"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [RedisConnectionError("refused"), RedisTimeoutError("timed out")],
)
async def test_health_reports_redis_connection_failures(failure: Exception) -> None:
    redis_manager = MagicMock()
    redis_manager.ping = AsyncMock(side_effect=failure)

    health = await HealthService(make_database_engine(), redis_manager).get_health()

    assert health.status == "degraded"
    assert health.checks["redis"] == "unavailable"
