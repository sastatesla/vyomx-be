"""Token-bucket rate limiting for outgoing HTTPX security probes."""

import asyncio
import time
from typing import Any

import httpx

try:
    from aiolimiter import AsyncLimiter
except ImportError:  # pragma: no cover - fallback when aiolimiter is not installed
    AsyncLimiter = None  # type: ignore[assignment]


class AuditRateLimiter:
    """Async token-bucket rate limiter backed by aiolimiter when available."""

    def __init__(self, max_rate_rps: float = 10.0) -> None:
        rate = max(0.5, float(max_rate_rps))
        self.max_rate_rps = rate
        self._limiter = AsyncLimiter(max_rate=rate, time_period=1.0) if AsyncLimiter else None
        self._lock = asyncio.Lock()
        self._min_interval = 1.0 / rate
        self._last_acquire = 0.0

    async def __aenter__(self) -> "AuditRateLimiter":
        if self._limiter is not None:
            await self._limiter.__aenter__()
        else:
            async with self._lock:
                now = time.monotonic()
                wait = self._min_interval - (now - self._last_acquire)
                if wait > 0:
                    await asyncio.sleep(wait)
                self._last_acquire = time.monotonic()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._limiter is not None:
            await self._limiter.__aexit__(exc_type, exc, tb)


class RateLimitedClient:
    """Thin httpx.AsyncClient proxy that enforces AuditRateLimiter on every request."""

    def __init__(self, client: httpx.AsyncClient, limiter: AuditRateLimiter) -> None:
        self._client = client
        self._limiter = limiter

    @property
    def headers(self) -> httpx.Headers:
        return self._client.headers

    @property
    def cookies(self) -> httpx.Cookies:
        return self._client.cookies

    async def request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        async with self._limiter:
            return await self._client.request(method, url, **kwargs)

    async def get(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("POST", url, **kwargs)

    async def put(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("PUT", url, **kwargs)

    async def patch(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("PATCH", url, **kwargs)

    async def delete(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("DELETE", url, **kwargs)

    async def options(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("OPTIONS", url, **kwargs)

    async def head(self, url: str, **kwargs: Any) -> httpx.Response:
        return await self.request("HEAD", url, **kwargs)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._client, name)
