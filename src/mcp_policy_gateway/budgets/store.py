"""Atomic counters for budgets: Redis in production, in-process memory as a fallback.

The memory store is per-process: with several gateway replicas each enforces its own
limits, so production deployments must set ``GATEWAY_REDIS_URL``.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from redis.asyncio import Redis

_PURGE_EVERY = 1024


class CounterStore(Protocol):
    async def incr(self, key: str, amount: float, *, ttl_seconds: int) -> float: ...

    async def get(self, key: str) -> float: ...

    async def set(self, key: str, value: float, *, ttl_seconds: int | None) -> None: ...


class MemoryStore:
    def __init__(self, monotonic: Callable[[], float] = time.monotonic) -> None:
        self._monotonic = monotonic
        self._data: dict[str, tuple[float, float | None]] = {}
        self._writes = 0

    async def incr(self, key: str, amount: float, *, ttl_seconds: int) -> float:
        value = await self.get(key) + amount
        await self.set(key, value, ttl_seconds=ttl_seconds)
        return value

    async def get(self, key: str) -> float:
        item = self._data.get(key)
        if item is None:
            return 0.0
        value, expires_at = item
        if expires_at is not None and expires_at <= self._monotonic():
            del self._data[key]
            return 0.0
        return value

    async def set(self, key: str, value: float, *, ttl_seconds: int | None) -> None:
        expires_at = None if ttl_seconds is None else self._monotonic() + ttl_seconds
        self._data[key] = (value, expires_at)
        self._writes += 1
        if self._writes % _PURGE_EVERY == 0:
            now = self._monotonic()
            self._data = {k: v for k, v in self._data.items() if v[1] is None or v[1] > now}


class RedisStore:
    def __init__(self, redis: Redis) -> None:
        self._redis = redis

    async def incr(self, key: str, amount: float, *, ttl_seconds: int) -> float:
        async with self._redis.pipeline(transaction=True) as pipe:
            pipe.incrbyfloat(key, amount)
            pipe.expire(key, ttl_seconds)
            value, _ = await pipe.execute()
        return float(value)

    async def get(self, key: str) -> float:
        value = await self._redis.get(key)
        return 0.0 if value is None else float(value)

    async def set(self, key: str, value: float, *, ttl_seconds: int | None) -> None:
        await self._redis.set(key, value, ex=ttl_seconds)
