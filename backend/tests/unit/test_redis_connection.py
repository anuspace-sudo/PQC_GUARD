from unittest.mock import AsyncMock, MagicMock

import pytest
from redis.exceptions import ConnectionError as RedisConnectionError

from app.services.redis import RedisConnectionManager


@pytest.mark.asyncio
async def test_connect_pings_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    client = MagicMock()
    client.ping = AsyncMock(return_value=True)
    client.aclose = AsyncMock()
    monkeypatch.setattr(
        "app.services.redis.Redis.from_url",
        MagicMock(return_value=client),
    )

    manager = RedisConnectionManager("redis://redis:6379/0")
    await manager.connect()

    client.ping.assert_awaited_once()


@pytest.mark.asyncio
async def test_ping_raises_connection_error(monkeypatch: pytest.MonkeyPatch) -> None:
    client = MagicMock()
    client.ping = AsyncMock(side_effect=RedisConnectionError("refused"))
    monkeypatch.setattr(
        "app.services.redis.Redis.from_url",
        MagicMock(return_value=client),
    )

    manager = RedisConnectionManager("redis://redis:6379/0")
    with pytest.raises(RedisConnectionError):
        await manager.connect()
