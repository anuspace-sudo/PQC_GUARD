import hashlib
import hmac
import math

from redis.exceptions import RedisError

from app.core.config import Settings
from app.services.redis import RedisConnectionManager

_INCREMENT_WITH_EXPIRY = """
local count = redis.call('INCR', KEYS[1])
local ttl = redis.call('PTTL', KEYS[1])
if ttl < 0 then
    redis.call('PEXPIRE', KEYS[1], ARGV[1])
    ttl = redis.call('PTTL', KEYS[1])
end
return {count, ttl}
"""


class RateLimitUnavailableError(RuntimeError):
    pass


class RateLimitExceededError(RuntimeError):
    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__("Rate limit exceeded")
        self.retry_after_seconds = retry_after_seconds


class RateLimitService:
    def __init__(
        self, redis_manager: RedisConnectionManager, settings: Settings
    ) -> None:
        self._redis_manager = redis_manager
        self._settings = settings

    def _key(self, category: str, subject: str) -> str:
        secret = self._settings.csrf_signing_secret.encode("utf-8")
        digest = hmac.new(
            secret,
            b"iam-rate-limit\x00" + subject.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
        return f"iam:rate:{category}:{digest}"

    async def consume(self, category: str, subject: str, limit: int) -> None:
        key = self._key(category, subject)
        window_ms = self._settings.rate_limit_window_seconds * 1000
        try:
            count, ttl_ms = await self._redis_manager.client.eval(
                _INCREMENT_WITH_EXPIRY, 1, key, window_ms
            )
        except (RedisError, TimeoutError, OSError, RuntimeError) as exc:
            raise RateLimitUnavailableError("Rate limiting is unavailable") from exc

        if int(count) > limit:
            retry_after = max(1, math.ceil(int(ttl_ms) / 1000))
            raise RateLimitExceededError(retry_after)
