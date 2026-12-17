import asyncio
import os
from uuid import uuid4

import pytest

from app.core.config import Settings
from app.services.rate_limit import RateLimitExceededError, RateLimitService
from app.services.redis import RedisConnectionManager


@pytest.mark.asyncio
async def test_lua_rate_limit_counter_and_expiry_with_redis() -> None:
    redis_url = os.environ.get("TEST_REDIS_URL")
    if not redis_url:
        pytest.skip("TEST_REDIS_URL must point to a dedicated Redis test instance")

    settings = Settings(
        _env_file=None,
        redis_url=redis_url,
        rate_limit_window_seconds=2,
    )
    manager = RedisConnectionManager(redis_url)
    try:
        await manager.connect()
        service = RateLimitService(manager, settings)
        subject = f"parallel-{uuid4()}"
        key = service._key("test", subject)
        await manager.client.delete(key)

        async def consume() -> bool:
            try:
                await service.consume("test", subject, limit=3)
                return True
            except RateLimitExceededError:
                return False

        outcomes = await asyncio.gather(*(consume() for _ in range(10)))
        assert sum(outcomes) == 3
        assert await manager.client.get(key) == "10"
        ttl_ms = await manager.client.pttl(key)
        assert 0 < ttl_ms <= 2000
    finally:
        await manager.close()
