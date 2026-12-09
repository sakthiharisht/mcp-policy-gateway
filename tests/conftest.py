from __future__ import annotations

import copy
import hashlib
import os
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcp_policy_gateway.db import Base, create_engine, init_db

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_POLICY = REPO_ROOT / "policies" / "demo.yaml"

_SPAN_EXPORTER = InMemorySpanExporter()
_PROVIDER = TracerProvider()
_PROVIDER.add_span_processor(SimpleSpanProcessor(_SPAN_EXPORTER))
trace.set_tracer_provider(_PROVIDER)


@pytest.fixture
def anyio_backend() -> str:
    """Async tests use anyio's plugin, which runs fixtures and the test in one task."""
    return "asyncio"


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


_BUDGETS: dict[str, Any] = {
    "session": {
        "max_calls": 50,
        "max_calls_per_minute": 5,
        "max_cost_usd": 1.0,
        "breaker_cooldown_seconds": 30,
    },
    "tenant": {"max_calls_per_minute": 100, "max_cost_usd_per_day": 10.0},
}


def _tenant(tenant_id: str) -> dict[str, Any]:
    return {
        "deny_tools": ["crm_admin_*"],
        "approval_ttl_seconds": 600,
        "budgets": copy.deepcopy(_BUDGETS),
        "roles": {
            "agent": {
                "tools": {
                    "crm_get_customer": {
                        "risk": "READ",
                        "arguments": {
                            "properties": {
                                "customer_id": {
                                    "type": "string",
                                    "pattern": "^${tenant_id}-C[0-9]+$",
                                }
                            }
                        },
                    },
                    "crm_search_customers": {
                        "risk": "READ",
                        "arguments": {
                            "properties": {
                                "tenant_id": {"const": "${tenant_id}"},
                                "query": {"type": "string", "maxLength": 100},
                            }
                        },
                    },
                    "crm_run_report": {
                        "risk": "READ",
                        "arguments": {
                            "properties": {
                                "tenant_id": {"const": "${tenant_id}"},
                                "sql": {"type": "string", "format": "sql-select"},
                            }
                        },
                    },
                    "crm_get_ticket": {
                        "risk": "READ",
                        "arguments": {
                            "properties": {
                                "ticket_id": {"type": "string", "pattern": "^${tenant_id}-T[0-9]+$"}
                            }
                        },
                    },
                    "crm_update_ticket": {
                        "risk": "WRITE_APPROVAL_REQUIRED",
                        "preview": {"tool": "crm_get_ticket", "args": ["ticket_id"]},
                        "arguments": {
                            "properties": {
                                "ticket_id": {
                                    "type": "string",
                                    "pattern": "^${tenant_id}-T[0-9]+$",
                                },
                                "status": {"enum": ["open", "pending", "closed"]},
                                "note": {"type": "string", "maxLength": 500},
                            },
                            "required": ["status"],
                        },
                    },
                    "crm_check_sync_status": {"risk": "READ"},
                    "crm_delete_customer": {"risk": "FORBIDDEN"},
                    "crm_admin_export_all_customers": {"risk": "READ"},
                }
            },
            "approver": {"capabilities": ["approve"]},
            "admin": {"capabilities": ["approve", "kill_switch", "audit"]},
        },
        "principals": [
            {
                "id": f"{tenant_id}-agent",
                "role": "agent",
                "api_key_sha256": sha256(f"{tenant_id}-agent-key"),
            },
            {
                "id": f"{tenant_id}-approver",
                "role": "approver",
                "api_key_sha256": sha256(f"{tenant_id}-approver-key"),
            },
            {
                "id": f"{tenant_id}-admin",
                "role": "admin",
                "api_key_sha256": sha256(f"{tenant_id}-admin-key"),
            },
        ],
    }


def make_policy() -> dict[str, Any]:
    """A two-tenant policy used by unit tests; mutate the returned dict freely."""
    return {
        "version": 1,
        "pricing": {"usd_per_1k_tokens": 0.01},
        "tenants": {"acme": _tenant("acme"), "globex": _tenant("globex")},
    }


@pytest.fixture
def policy_dict() -> dict[str, Any]:
    return make_policy()


@pytest.fixture
def spans() -> Iterator[InMemorySpanExporter]:
    _SPAN_EXPORTER.clear()
    yield _SPAN_EXPORTER
    _SPAN_EXPORTER.clear()


class FakeClock:
    """Deterministic epoch clock shared by budgets, approvals and audit."""

    def __init__(self, start: float = 1_800_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
async def sessionmaker(tmp_path: Path) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    """A fresh database per test: SQLite by default, Postgres when TEST_DATABASE_URL is set."""
    url = os.environ.get("TEST_DATABASE_URL") or f"sqlite+aiosqlite:///{tmp_path / 'test.db'}"
    engine = create_engine(url)
    if url.startswith("postgresql"):
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.drop_all)
    await init_db(engine)
    yield async_sessionmaker(engine, expire_on_commit=False)
    await engine.dispose()
