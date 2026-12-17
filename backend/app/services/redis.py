from redis.asyncio import Redis
from redis.exceptions import RedisError


class RedisConnectionManager:
    def __init__(self, url: str) -> None:
        self._url = url
        self._client: Redis | None = None

    async def connect(self) -> None:
        self._client = Redis.from_url(self._url, decode_responses=True)
        await self.ping()

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def ping(self) -> bool:
        if self._client is None:
            raise RuntimeError("Redis connection manager is not connected")
        return bool(await self._client.ping())

    @property
    def client(self) -> Redis:
        if self._client is None:
            raise RuntimeError("Redis connection manager is not connected")
        return self._client
