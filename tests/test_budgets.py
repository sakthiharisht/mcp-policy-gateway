from __future__ import annotations

from collections.abc import AsyncIterator

import pytest
from fakeredis import FakeAsyncRedis

from mcp_policy_gateway.budgets import BudgetEnforcer, CounterStore, MemoryStore, RedisStore
from mcp_policy_gateway.policy.models import Budgets, SessionBudget, TenantBudget
from tests.conftest import FakeClock

pytestmark = pytest.mark.anyio

BUDGETS = Budgets(
    session=SessionBudget(
        max_calls=8, max_calls_per_minute=5, max_cost_usd=1.0, breaker_cooldown_seconds=30
    ),
    tenant=TenantBudget(max_calls_per_minute=12, max_cost_usd_per_day=3.0),
)


@pytest.fixture(params=["memory", "redis"])
async def store(request: pytest.FixtureRequest) -> AsyncIterator[CounterStore]:
    if request.param == "memory":
        yield MemoryStore()
    else:
        redis = FakeAsyncRedis()
        yield RedisStore(redis)
        await redis.aclose()


@pytest.fixture
def enforcer(store: CounterStore, clock: FakeClock) -> BudgetEnforcer:
    return BudgetEnforcer(store, clock)


async def test_store_counts(store: CounterStore) -> None:
    assert await store.get("k") == 0.0
    assert await store.incr("k", 1, ttl_seconds=60) == 1.0
    assert await store.incr("k", 0.5, ttl_seconds=60) == 1.5
    await store.set("k", 7, ttl_seconds=None)
    assert await store.get("k") == 7.0


async def test_memory_store_expires_keys() -> None:
    now = [0.0]
    store = MemoryStore(monotonic=lambda: now[0])
    await store.incr("k", 1, ttl_seconds=10)
    now[0] = 11
    assert await store.get("k") == 0.0


async def test_calls_within_limits_are_admitted(enforcer: BudgetEnforcer) -> None:
    for _ in range(5):
        assert await enforcer.admit("acme", "s1", BUDGETS) is None


async def test_retry_storm_trips_breaker_then_recovers(
    enforcer: BudgetEnforcer, clock: FakeClock
) -> None:
    results = [await enforcer.admit("acme", "s1", BUDGETS) for _ in range(7)]
    assert results[:5] == [None] * 5
    assert results[5:] == ["rate_limited", "circuit_open"]
    clock.advance(29)
    assert await enforcer.admit("acme", "s1", BUDGETS) == "circuit_open"
    clock.advance(2)
    assert await enforcer.admit("acme", "s1", BUDGETS) is None


async def test_breaker_is_per_session(enforcer: BudgetEnforcer) -> None:
    for _ in range(6):
        await enforcer.admit("acme", "s1", BUDGETS)
    assert await enforcer.admit("acme", "s1", BUDGETS) == "circuit_open"
    assert await enforcer.admit("acme", "s2", BUDGETS) is None
    assert await enforcer.admit("globex", "s1", BUDGETS) is None


async def test_session_call_ceiling(enforcer: BudgetEnforcer, clock: FakeClock) -> None:
    for _ in range(8):
        assert await enforcer.admit("acme", "s1", BUDGETS) is None
        clock.advance(15)  # stay under the per-minute limit
    assert await enforcer.admit("acme", "s1", BUDGETS) == "session_call_budget_exhausted"


async def test_tenant_rate_limit_spans_sessions(enforcer: BudgetEnforcer) -> None:
    for i in range(12):
        assert await enforcer.admit("acme", f"s{i}", BUDGETS) is None
    assert await enforcer.admit("acme", "s99", BUDGETS) == "tenant_rate_limited"
    assert await enforcer.admit("globex", "s99", BUDGETS) is None


async def test_session_cost_ceiling(enforcer: BudgetEnforcer) -> None:
    await enforcer.charge("acme", "s1", 0.6)
    assert await enforcer.admit("acme", "s1", BUDGETS) is None
    await enforcer.charge("acme", "s1", 0.6)
    assert await enforcer.admit("acme", "s1", BUDGETS) == "session_cost_budget_exhausted"
    assert await enforcer.admit("acme", "s2", BUDGETS) is None


async def test_tenant_daily_cost_ceiling_resets_next_day(
    enforcer: BudgetEnforcer, clock: FakeClock
) -> None:
    for i in range(4):
        await enforcer.charge("acme", f"s{i}", 0.9)
    assert await enforcer.admit("acme", "fresh", BUDGETS) == "tenant_cost_budget_exhausted"
    clock.advance(86_400)
    assert await enforcer.admit("acme", "fresh", BUDGETS) is None


async def test_kill_switch_is_scoped_to_tenant_and_session(enforcer: BudgetEnforcer) -> None:
    await enforcer.kill("acme", "s1")
    assert await enforcer.is_killed("acme", "s1")
    assert await enforcer.admit("acme", "s1", BUDGETS) == "kill_switch"
    assert await enforcer.admit("acme", "s2", BUDGETS) is None
    assert await enforcer.admit("globex", "s1", BUDGETS) is None


async def test_kill_switch_survives_time(enforcer: BudgetEnforcer, clock: FakeClock) -> None:
    await enforcer.kill("acme", "s1")
    clock.advance(7 * 86_400)
    assert await enforcer.admit("acme", "s1", BUDGETS) == "kill_switch"
