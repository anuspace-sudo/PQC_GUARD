import logging

from redis.exceptions import RedisError
from redis.exceptions import TimeoutError as RedisTimeoutError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from app.schemas.health import HealthResponse
from app.services.redis import RedisConnectionManager

logger = logging.getLogger(__name__)


class HealthService:
    def __init__(
        self, database_engine: AsyncEngine, redis_manager: RedisConnectionManager
    ) -> None:
        self._database_engine = database_engine
        self._redis_manager = redis_manager

    async def get_health(self) -> HealthResponse:
        postgres_status = await self._check_postgres()
        redis_status = await self._check_redis()
        statuses = {
            "application": "ok",
            "postgres": postgres_status,
            "redis": redis_status,
        }
        overall_status = (
            "ok" if all(status == "ok" for status in statuses.values()) else "degraded"
        )
        return HealthResponse(status=overall_status, checks=statuses)

    async def _check_postgres(self) -> str:
        try:
            async with self._database_engine.connect() as connection:
                await connection.execute(text("SELECT 1"))
        except (SQLAlchemyError, TimeoutError, OSError):
            logger.warning("PostgreSQL health check failed")
            return "unavailable"
        except Exception as exc:
            logger.error(
                "Unexpected PostgreSQL health check failure: %s",
                type(exc).__name__,
            )
            return "unavailable"
        return "ok"

    async def _check_redis(self) -> str:
        try:
            await self._redis_manager.ping()
        except (RedisError, RedisTimeoutError, TimeoutError, OSError):
            logger.warning("Redis health check failed")
            return "unavailable"
        except Exception as exc:
            logger.error(
                "Unexpected Redis health check failure: %s",
                type(exc).__name__,
            )
            return "unavailable"
        return "ok"
