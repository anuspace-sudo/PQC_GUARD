from unittest.mock import AsyncMock, MagicMock

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.services.cache import CacheService, CacheUnavailableError


@pytest.mark.asyncio
async def test_cache_uses_configured_default_expiration() -> None:
    redis_manager = MagicMock()
    redis_manager.client.set = AsyncMock()
    cache = CacheService(redis_manager, default_ttl_seconds=120)

    await cache.set("public:summary", "cached")

    redis_manager.client.set.assert_awaited_once_with(
        "public:summary", "cached", ex=120
    )


@pytest.mark.asyncio
async def test_cache_rejects_non_positive_expiration() -> None:
    redis_manager = MagicMock()
    redis_manager.client.set = AsyncMock()
    cache = CacheService(redis_manager, default_ttl_seconds=120)

    with pytest.raises(ValueError, match="at least one second"):
        await cache.set("public:summary", "cached", expires_in=0)

    redis_manager.client.set.assert_not_awaited()


@pytest.mark.asyncio
async def test_cache_hit_and_miss() -> None:
    redis_manager = MagicMock()
    redis_manager.client.get = AsyncMock(side_effect=["cached", None])
    cache = CacheService(redis_manager, default_ttl_seconds=120)

    assert await cache.get("public:summary") == "cached"
    assert await cache.get("missing:key") is None


@pytest.mark.asyncio
async def test_cache_delete_returns_deleted_count() -> None:
    redis_manager = MagicMock()
    redis_manager.client.delete = AsyncMock(return_value=2)
    cache = CacheService(redis_manager, default_ttl_seconds=120)

    assert await cache.delete("public:*") == 2


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "failure",
    [RedisConnectionError("refused"), RedisTimeoutError("timed out")],
)
async def test_cache_connection_failure_is_explicit(failure: Exception) -> None:
    redis_manager = MagicMock()
    redis_manager.client.get = AsyncMock(side_effect=failure)
    cache = CacheService(redis_manager, default_ttl_seconds=120)

    with pytest.raises(CacheUnavailableError, match="Cache is unavailable"):
        await cache.get("public:summary")


@pytest.mark.asyncio
async def test_cache_get_or_default_falls_back_when_redis_is_unavailable() -> None:
    redis_manager = MagicMock()
    redis_manager.client.get = AsyncMock(
        side_effect=RedisConnectionError("refused")
    )
    cache = CacheService(redis_manager, default_ttl_seconds=120)

    assert await cache.get_or_default("public:summary", "fallback") == "fallback"
