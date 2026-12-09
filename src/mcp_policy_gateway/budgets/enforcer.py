"""Per-tenant and per-session ceilings, a retry-storm circuit breaker and a kill switch."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from mcp_policy_gateway.budgets.store import CounterStore
    from mcp_policy_gateway.policy.models import Budgets

MINUTE = 60
DAY = 86_400
KILL_TTL_SECONDS = 30 * DAY


def _key(kind: str, *parts: object) -> str:
    return ":".join(["mpg", kind, *map(str, parts)])


class BudgetEnforcer:
    def __init__(self, store: CounterStore, clock: Callable[[], float] = time.time) -> None:
        self._store = store
        self._clock = clock

    async def kill(self, tenant_id: str, session_id: str) -> None:
        await self._store.set(_key("kill", tenant_id, session_id), 1, ttl_seconds=KILL_TTL_SECONDS)

    async def is_killed(self, tenant_id: str, session_id: str) -> bool:
        return await self._store.get(_key("kill", tenant_id, session_id)) > 0

    async def admit(self, tenant_id: str, session_id: str, budgets: Budgets) -> str | None:
        """Count one call attempt; return a block reason, or None if it may proceed."""
        now = self._clock()
        minute, day = int(now // MINUTE), int(now // DAY)
        session, tenant = budgets.session, budgets.tenant

        if await self.is_killed(tenant_id, session_id):
            return "kill_switch"
        breaker = _key("breaker", tenant_id, session_id)
        if await self._store.get(breaker) > now:
            return "circuit_open"

        rate = _key("rate", tenant_id, session_id, minute)
        if await self._store.incr(rate, 1, ttl_seconds=2 * MINUTE) > session.max_calls_per_minute:
            # Open the breaker and give the session a fresh window once it closes.
            until = now + session.breaker_cooldown_seconds
            await self._store.set(breaker, until, ttl_seconds=session.breaker_cooldown_seconds + 1)
            await self._store.set(rate, 0, ttl_seconds=2 * MINUTE)
            return "rate_limited"
        tenant_rate = _key("tenant_rate", tenant_id, minute)
        if await self._store.incr(tenant_rate, 1, ttl_seconds=2 * MINUTE) > (
            tenant.max_calls_per_minute
        ):
            return "tenant_rate_limited"
        calls = _key("calls", tenant_id, session_id)
        if await self._store.incr(calls, 1, ttl_seconds=DAY) > session.max_calls:
            return "session_call_budget_exhausted"
        if await self._store.get(_key("cost", tenant_id, session_id)) >= session.max_cost_usd:
            return "session_cost_budget_exhausted"
        if await self._store.get(_key("tenant_cost", tenant_id, day)) >= (
            tenant.max_cost_usd_per_day
        ):
            return "tenant_cost_budget_exhausted"
        return None

    async def charge(self, tenant_id: str, session_id: str, cost_usd: float) -> None:
        day = int(self._clock() // DAY)
        await self._store.incr(_key("cost", tenant_id, session_id), cost_usd, ttl_seconds=DAY)
        await self._store.incr(_key("tenant_cost", tenant_id, day), cost_usd, ttl_seconds=2 * DAY)
