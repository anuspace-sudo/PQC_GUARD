from unittest.mock import AsyncMock, MagicMock

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import Settings
from app.services.rate_limit import (
    RateLimitExceededError,
    RateLimitService,
    RateLimitUnavailableError,
)


@pytest.mark.asyncio
async def test_lua_counter_sets_expiry_atomically_and_enforces_limit() -> None:
    manager = MagicMock()
    manager.client.eval = AsyncMock(side_effect=[[1, 60000], [3, 30000]])
    limiter = RateLimitService(manager, Settings(_env_file=None))

    await limiter.consume("login-ip", "127.0.0.1", 2)
    with pytest.raises(RateLimitExceededError) as error:
        await limiter.consume("login-ip", "127.0.0.1", 2)

    assert error.value.retry_after_seconds == 30
    script = manager.client.eval.await_args_list[0].args[0]
    assert "INCR" in script and "PTTL" in script and "PEXPIRE" in script


@pytest.mark.asyncio
async def test_redis_outage_fails_closed() -> None:
    manager = MagicMock()
    manager.client.eval = AsyncMock(side_effect=RedisConnectionError("offline"))
    limiter = RateLimitService(manager, Settings(_env_file=None))

    with pytest.raises(RateLimitUnavailableError):
        await limiter.consume("login-ip", "127.0.0.1", 5)
