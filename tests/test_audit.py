from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcp_policy_gateway.observability import GENESIS_HASH, AuditEntry, AuditLog
from tests.conftest import FakeClock

pytestmark = pytest.mark.anyio


def entry(tenant: str = "acme", decision: str = "allowed", **overrides: object) -> AuditEntry:
    values: dict[str, object] = {
        "tenant_id": tenant,
        "session_id": "s1",
        "principal_id": f"{tenant}-agent",
        "tool": "crm_get_customer",
        "decision": decision,
        "reason": "allowed",
        "arguments": {"customer_id": f"{tenant}-C001", "note": "[REDACTED:EMAIL:abcd1234]"},
        "redaction_count": 1,
        "latency_ms": 3.25,
    }
    values.update(overrides)
    return AuditEntry(**values)  # type: ignore[arg-type]


@pytest.fixture
def audit(sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock) -> AuditLog:
    return AuditLog(sessionmaker, clock)


async def test_records_form_a_per_tenant_hash_chain(audit: AuditLog) -> None:
    first = await audit.append(entry())
    second = await audit.append(entry(decision="blocked"))
    other = await audit.append(entry(tenant="globex"))
    assert (first.seq, first.prev_hash) == (1, GENESIS_HASH)
    assert (second.seq, second.prev_hash) == (2, first.hash)
    assert (other.seq, other.prev_hash) == (1, GENESIS_HASH)


async def test_verify_accepts_an_intact_chain(audit: AuditLog) -> None:
    for _ in range(5):
        await audit.append(entry())
    result = await audit.verify("acme")
    assert result.ok
    assert result.records == 5
    assert result.first_bad_seq is None
    assert result.head_hash is not None


async def test_verify_on_empty_chain(audit: AuditLog) -> None:
    result = await audit.verify("acme")
    assert (result.ok, result.records, result.head_hash) == (True, 0, None)


async def test_audit_log_is_append_only(
    audit: AuditLog, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await audit.append(entry())
    async with sessionmaker() as db:
        with pytest.raises(DBAPIError, match="append-only"):
            await db.execute(text("UPDATE audit_log SET decision = 'allowed'"))
        await db.rollback()
        with pytest.raises(DBAPIError, match="append-only"):
            await db.execute(text("DELETE FROM audit_log"))


async def _bypass_triggers_and_run(
    sessionmaker: async_sessionmaker[AsyncSession], sql: str
) -> None:
    """Simulate an attacker with DDL rights: drop the guard triggers, then tamper."""
    async with sessionmaker() as db, db.begin():
        if db.bind.dialect.name == "sqlite":
            await db.execute(text("DROP TRIGGER audit_log_no_update"))
            await db.execute(text("DROP TRIGGER audit_log_no_delete"))
        else:
            await db.execute(text("ALTER TABLE audit_log DISABLE TRIGGER USER"))
        await db.execute(text(sql))


async def test_verify_detects_modified_record(
    audit: AuditLog, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    for _ in range(4):
        await audit.append(entry(decision="blocked", reason="argument_violation"))
    await _bypass_triggers_and_run(
        sessionmaker, "UPDATE audit_log SET decision = 'allowed' WHERE seq = 3"
    )
    result = await audit.verify("acme")
    assert (result.ok, result.first_bad_seq) == (False, 3)


async def test_verify_detects_deleted_record(
    audit: AuditLog, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    for _ in range(4):
        await audit.append(entry())
    await _bypass_triggers_and_run(sessionmaker, "DELETE FROM audit_log WHERE seq = 2")
    result = await audit.verify("acme")
    assert (result.ok, result.first_bad_seq) == (False, 3)


async def test_concurrent_appends_keep_the_chain_linear(audit: AuditLog) -> None:
    await asyncio.gather(*(audit.append(entry()) for _ in range(25)))
    result = await audit.verify("acme")
    assert (result.ok, result.records) == (True, 25)


async def test_concurrent_appends_from_separate_writers(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    """Two AuditLog instances model two gateway replicas sharing one database."""
    writers = [AuditLog(sessionmaker, clock), AuditLog(sessionmaker, clock)]
    await asyncio.gather(*(writers[i % 2].append(entry()) for i in range(20)))
    result = await writers[0].verify("acme")
    assert (result.ok, result.records) == (True, 20)
