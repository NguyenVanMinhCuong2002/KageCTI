import redis.asyncio as aioredis

from app.core.config import get_settings

_redis: aioredis.Redis | None = None


def get_redis() -> aioredis.Redis:
    global _redis
    if _redis is None:
        _redis = aioredis.from_url(get_settings().redis_url, decode_responses=True)
    return _redis


def new_redis() -> aioredis.Redis:
    """Fresh client for Celery tasks (one event loop per task)."""
    return aioredis.from_url(get_settings().redis_url, decode_responses=True)
