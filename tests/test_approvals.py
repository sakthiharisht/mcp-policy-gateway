from __future__ import annotations

import asyncio

import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcp_policy_gateway.approvals import ApprovalError, ApprovalService, ApprovalStatus
from mcp_policy_gateway.db import ApprovalRecord
from mcp_policy_gateway.policy import Principal
from tests.conftest import FakeClock

pytestmark = pytest.mark.anyio

AGENT = Principal(id="acme-agent", tenant_id="acme", role="agent")
APPROVER = Principal(id="acme-approver", tenant_id="acme", role="approver")
GLOBEX_APPROVER = Principal(id="globex-approver", tenant_id="globex", role="approver")


@pytest.fixture
def service(sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock) -> ApprovalService:
    return ApprovalService(sessionmaker, clock)


async def pending(service: ApprovalService, ttl: int = 600) -> ApprovalRecord:
    return await service.create(
        principal=AGENT,
        session_id="s1",
        tool="crm_update_ticket",
        arguments={"ticket_id": "acme-T1001", "status": "closed"},
        preview={"diff": {"status": {"from": "open", "to": "closed"}}},
        ttl_seconds=ttl,
    )


async def test_create_persists_a_pending_request(
    service: ApprovalService, clock: FakeClock
) -> None:
    record = await pending(service)
    assert len(record.id) == 32
    assert record.status == ApprovalStatus.PENDING
    assert record.expires_at == clock.now + 600
    assert (await service.get("acme", record.id)) is not None


async def test_claim_is_single_use(service: ApprovalService) -> None:
    record = await pending(service)
    claimed = await service.claim(APPROVER, record.id)
    assert (claimed.status, claimed.decided_by) == (ApprovalStatus.APPROVED, "acme-approver")
    with pytest.raises(ApprovalError) as replay:
        await service.claim(APPROVER, record.id)
    assert (replay.value.status_code, replay.value.code) == (409, "approval_already_decided")


async def test_concurrent_claims_have_exactly_one_winner(service: ApprovalService) -> None:
    record = await pending(service)
    results = await asyncio.gather(
        *(service.claim(APPROVER, record.id) for _ in range(5)), return_exceptions=True
    )
    winners = [r for r in results if isinstance(r, ApprovalRecord)]
    losers = [r for r in results if isinstance(r, ApprovalError)]
    assert (len(winners), len(losers)) == (1, 4)


async def test_self_approval_is_forbidden(service: ApprovalService) -> None:
    record = await pending(service)
    with pytest.raises(ApprovalError) as err:
        await service.claim(AGENT, record.id)
    assert (err.value.status_code, err.value.code) == (403, "self_approval_forbidden")


async def test_other_tenant_cannot_see_or_claim(service: ApprovalService) -> None:
    record = await pending(service)
    assert await service.get("globex", record.id) is None
    with pytest.raises(ApprovalError) as err:
        await service.claim(GLOBEX_APPROVER, record.id)
    assert (err.value.status_code, err.value.code) == (404, "approval_not_found")


async def test_expired_requests_cannot_be_claimed(
    service: ApprovalService, clock: FakeClock
) -> None:
    record = await pending(service, ttl=60)
    clock.advance(60)
    with pytest.raises(ApprovalError) as err:
        await service.claim(APPROVER, record.id)
    assert (err.value.status_code, err.value.code) == (410, "approval_expired")
    refreshed = await service.get("acme", record.id)
    assert refreshed is not None
    assert refreshed.status == ApprovalStatus.EXPIRED


async def test_reject_then_claim_fails(service: ApprovalService) -> None:
    record = await pending(service)
    rejected = await service.reject(APPROVER, record.id)
    assert rejected.status == ApprovalStatus.REJECTED
    with pytest.raises(ApprovalError) as err:
        await service.claim(APPROVER, record.id)
    assert err.value.status_code == 409


async def test_cancel_only_affects_pending(service: ApprovalService) -> None:
    record = await pending(service)
    assert await service.cancel("acme", record.id)
    assert not await service.cancel("acme", record.id)
    refreshed = await service.get("acme", record.id)
    assert refreshed is not None
    assert refreshed.status == ApprovalStatus.REJECTED


async def test_finish_records_outcome(service: ApprovalService) -> None:
    record = await pending(service)
    await service.claim(APPROVER, record.id)
    await service.finish(record.id, ApprovalStatus.EXECUTED, {"ok": True})
    refreshed = await service.get("acme", record.id)
    assert refreshed is not None
    assert (refreshed.status, refreshed.result) == (ApprovalStatus.EXECUTED, {"ok": True})


async def test_list_pending_is_tenant_scoped_and_skips_expired(
    service: ApprovalService, clock: FakeClock
) -> None:
    short = await pending(service, ttl=30)
    long = await pending(service, ttl=600)
    decided = await pending(service)
    await service.reject(APPROVER, decided.id)
    clock.advance(31)
    ids = [r.id for r in await service.list_pending("acme")]
    assert ids == [long.id]
    assert short.id not in ids
    assert await service.list_pending("globex") == []
