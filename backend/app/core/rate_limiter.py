"""Redis-backed sliding-bucket API rate limiting middleware."""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from app.db.redis_client import RedisClientAdapter


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Enforces per-client request-per-minute limits with Redis or memory fallback."""

    _EXEMPT_PATHS = frozenset({"/api/v1/health/live", "/api/v1/health/ready"})

    def __init__(self, app, *, use_memory_fallback: bool = False) -> None:  # type: ignore[no-untyped-def]
        super().__init__(app)
        self._cache: RedisClientAdapter | None = None
        self._use_memory_fallback = use_memory_fallback

    def _get_cache(self, request: Request) -> RedisClientAdapter:
        if self._cache is None:
            settings = getattr(request.app.state, "settings", None)
            use_mem = self._use_memory_fallback or (
                settings is not None and settings.app_env == "test"
            )
            self._cache = RedisClientAdapter(settings=settings, use_memory_fallback=use_mem)
        return self._cache

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        if request.url.path in self._EXEMPT_PATHS:
            return await call_next(request)

        settings = getattr(request.app.state, "settings", None)
        limit = getattr(settings, "rate_limit_requests_per_minute", 120)
        if limit <= 0:
            return await call_next(request)

        forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        client_ip = forwarded or (request.client.host if request.client else "unknown")
        bucket = int(time.time() // 60)
        key = f"ratelimit:{client_ip}:{bucket}"

        cache = self._get_cache(request)
        current = cache.increment_counter(key, ttl_seconds=60)
        remaining = max(0, limit - current)

        if current > limit:
            return JSONResponse(
                status_code=429,
                content={
                    "error": {
                        "code": "RATE_LIMIT_EXCEEDED",
                        "message": f"Rate limit exceeded ({limit} requests per minute).",
                    }
                },
                headers={
                    "Retry-After": "60",
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                },
            )

        response = await call_next(request)
        response.headers["X-RateLimit-Limit"] = str(limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        return response
