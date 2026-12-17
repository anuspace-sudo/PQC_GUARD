from redis.exceptions import RedisError
from redis.exceptions import TimeoutError as RedisTimeoutError

from app.services.redis import RedisConnectionManager


class CacheUnavailableError(RuntimeError):
    pass


class CacheService:
    def __init__(
        self, redis_manager: RedisConnectionManager, default_ttl_seconds: int
    ) -> None:
        self._redis_manager = redis_manager
        self._default_ttl_seconds = default_ttl_seconds

    async def get(self, key: str) -> str | None:
        try:
            return await self._redis_manager.client.get(key)
        except (RedisError, RedisTimeoutError, TimeoutError, OSError) as exc:
            raise CacheUnavailableError("Cache is unavailable") from exc

    async def get_or_default(self, key: str, default: str | None = None) -> str | None:
        try:
            return await self.get(key)
        except CacheUnavailableError:
            return default

    async def set(
        self, key: str, value: str, expires_in: int | None = None
    ) -> None:
        ttl = expires_in if expires_in is not None else self._default_ttl_seconds
        if ttl < 1:
            raise ValueError("Cache expiration must be at least one second")
        try:
            await self._redis_manager.client.set(key, value, ex=ttl)
        except (RedisError, RedisTimeoutError, TimeoutError, OSError) as exc:
            raise CacheUnavailableError("Cache is unavailable") from exc

    async def delete(self, key: str) -> int:
        try:
            return int(await self._redis_manager.client.delete(key))
        except (RedisError, RedisTimeoutError, TimeoutError, OSError) as exc:
            raise CacheUnavailableError("Cache is unavailable") from exc
