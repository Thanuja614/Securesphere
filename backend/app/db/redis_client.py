"""Redis client wrapper for caching, rate limiting, and token revocation."""

from __future__ import annotations

import threading
import time
from typing import Any

import redis

from app.core.config import Settings, get_settings


class InMemoryCacheBackend:
    """Thread-safe TTL cache fallback used in isolated unit/CI tests without Redis."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[str, tuple[str, float | None]] = {}

    def ping(self) -> bool:
        return True

    def set(self, key: str, value: str, ex: int | None = None) -> bool:
        expires_at = time.monotonic() + ex if ex is not None else None
        with self._lock:
            self._store[key] = (value, expires_at)
        return True

    def get(self, key: str) -> str | None:
        with self._lock:
            item = self._store.get(key)
            if item is None:
                return None
            value, expires_at = item
            if expires_at is not None and time.monotonic() >= expires_at:
                del self._store[key]
                return None
            return value

    def delete(self, key: str) -> int:
        with self._lock:
            return 1 if self._store.pop(key, None) is not None else 0

    def incr(self, key: str, ttl_seconds: int | None = None) -> int:
        with self._lock:
            now = time.monotonic()
            item = self._store.get(key)
            if item is None or (item[1] is not None and now >= item[1]):
                expires_at = now + ttl_seconds if ttl_seconds is not None else None
                self._store[key] = ("1", expires_at)
                return 1
            next_val = int(item[0]) + 1
            self._store[key] = (str(next_val), item[1])
            return next_val


class RedisClientAdapter:
    """Unified cache/revocation interface over Redis or test fallback."""

    def __init__(self, settings: Settings | None = None, *, use_memory_fallback: bool = False) -> None:
        cfg = settings or get_settings()
        self._memory = InMemoryCacheBackend()
        self._use_memory = use_memory_fallback
        self._client: redis.Redis[str] | None = None
        if not use_memory_fallback:
            self._client = redis.Redis.from_url(
                cfg.redis_url,
                decode_responses=True,
                socket_connect_timeout=1.5,
                socket_timeout=1.5,
            )

    def ping(self) -> bool:
        if self._use_memory or self._client is None:
            return self._memory.ping()
        try:
            return bool(self._client.ping())
        except redis.RedisError:
            return False

    def set_value(self, key: str, value: Any, ttl_seconds: int | None = None) -> bool:
        serialized = str(value)
        if self._use_memory or self._client is None:
            return self._memory.set(key, serialized, ex=ttl_seconds)
        try:
            return bool(self._client.set(key, serialized, ex=ttl_seconds))
        except redis.RedisError:
            return self._memory.set(key, serialized, ex=ttl_seconds)

    def get_value(self, key: str) -> str | None:
        if self._use_memory or self._client is None:
            return self._memory.get(key)
        try:
            return self._client.get(key)
        except redis.RedisError:
            return self._memory.get(key)

    def delete_key(self, key: str) -> int:
        if self._use_memory or self._client is None:
            return self._memory.delete(key)
        try:
            return int(self._client.delete(key))
        except redis.RedisError:
            return self._memory.delete(key)

    def increment_counter(self, key: str, ttl_seconds: int) -> int:
        if self._use_memory or self._client is None:
            return self._memory.incr(key, ttl_seconds=ttl_seconds)
        try:
            pipe = self._client.pipeline()
            pipe.incr(key)
            pipe.expire(key, ttl_seconds, nx=True)
            results = pipe.execute()
            return int(results[0])
        except redis.RedisError:
            return self._memory.incr(key, ttl_seconds=ttl_seconds)
