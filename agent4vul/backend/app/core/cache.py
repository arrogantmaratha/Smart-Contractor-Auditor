import json
from typing import Any, Optional
import redis
from fastapi import Depends
from functools import lru_cache
import os

# Redis configuration
REDIS_HOST = os.getenv("REDIS_HOST", "localhost")
REDIS_PORT = int(os.getenv("REDIS_PORT", 6379))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", None)
REDIS_DB = int(os.getenv("REDIS_DB", 0))
CACHE_TTL = int(os.getenv("CACHE_TTL", 3600))  # 1 hour default

@lru_cache()
def get_redis_client():
    """Get Redis client with connection pooling"""
    return redis.Redis(
        host=REDIS_HOST,
        port=REDIS_PORT,
        password=REDIS_PASSWORD,
        db=REDIS_DB,
        decode_responses=True
    )

class RedisCache:
    def __init__(self, redis_client: redis.Redis = Depends(get_redis_client)):
        self.redis = redis_client
        self.ttl = CACHE_TTL

    async def get(self, key: str) -> Optional[Any]:
        """Get value from cache"""
        data = self.redis.get(key)
        if data:
            return json.loads(data)
        return None

    async def set(self, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """Set value in cache with TTL"""
        try:
            serialized = json.dumps(value)
            return self.redis.set(key, serialized, ex=ttl or self.ttl)
        except Exception:
            return False

    async def delete(self, key: str) -> bool:
        """Delete key from cache"""
        return bool(self.redis.delete(key))

    async def exists(self, key: str) -> bool:
        """Check if key exists in cache"""
        return bool(self.redis.exists(key))

    async def clear_pattern(self, pattern: str) -> int:
        """Clear all keys matching pattern"""
        keys = self.redis.keys(pattern)
        if keys:
            return self.redis.delete(*keys)
        return 0

# Cache dependency
def get_cache(redis_client: redis.Redis = Depends(get_redis_client)) -> RedisCache:
    return RedisCache(redis_client)