"""Persistence and state machine for human-in-the-loop approvals.

pending -> approved -> executed | failed
pending -> rejected | expired

Every transition is a compare-and-set ``UPDATE ... WHERE status = :expected``, so an
approval can be consumed exactly once even with concurrent approvers or replicas.
Lookups are always tenant-scoped; another tenant's approval is indistinguishable from
a missing one.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcp_policy_gateway.db import ApprovalRecord
from mcp_policy_gateway.errors import GatewayError

if TYPE_CHECKING:
    from mcp_policy_gateway.policy import Principal


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    EXECUTED = "executed"
    FAILED = "failed"
    REJECTED = "rejected"
    EXPIRED = "expired"


class ApprovalError(GatewayError):
    pass


class ApprovalService:
    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], clock: Callable[[], float] = time.time
    ) -> None:
        self._sessions = sessions
        self._clock = clock

    async def create(
        self,
        *,
        principal: Principal,
        session_id: str,
        tool: str,
        arguments: dict[str, Any],
        preview: dict[str, Any],
        ttl_seconds: int,
    ) -> ApprovalRecord:
        now = self._clock()
        record = ApprovalRecord(
            id=uuid.uuid4().hex,
            tenant_id=principal.tenant_id,
            session_id=session_id,
            requester_id=principal.id,
            requester_role=principal.role,
            tool=tool,
            arguments=arguments,
            preview=preview,
            status=ApprovalStatus.PENDING,
            created_at=now,
            expires_at=now + ttl_seconds,
        )
        async with self._sessions() as db, db.begin():
            db.add(record)
        return record

    async def get(self, tenant_id: str, approval_id: str) -> ApprovalRecord | None:
        """Tenant-scoped lookup; pending requests past their TTL are marked expired."""
        record = await self._load(tenant_id, approval_id)
        if record and record.status == ApprovalStatus.PENDING and self._expired(record):
            await self._transition(record, ApprovalStatus.PENDING, ApprovalStatus.EXPIRED)
            record = await self._load(tenant_id, approval_id)
        return record

    async def list_pending(self, tenant_id: str) -> list[ApprovalRecord]:
        async with self._sessions() as db:
            rows = await db.scalars(
                select(ApprovalRecord)
                .where(
                    ApprovalRecord.tenant_id == tenant_id,
                    ApprovalRecord.status == ApprovalStatus.PENDING,
                    ApprovalRecord.expires_at > self._clock(),
                )
                .order_by(ApprovalRecord.created_at)
            )
            return list(rows)

    async def claim(self, approver: Principal, approval_id: str) -> ApprovalRecord:
        """Consume a pending approval on behalf of ``approver`` (single use)."""
        record = await self._decidable(approver, approval_id)
        await self._transition(
            record,
            ApprovalStatus.PENDING,
            ApprovalStatus.APPROVED,
            decided_by=approver.id,
            decided_at=self._clock(),
        )
        return await self._reload(record)

    async def reject(self, approver: Principal, approval_id: str) -> ApprovalRecord:
        record = await self._decidable(approver, approval_id)
        await self._transition(
            record,
            ApprovalStatus.PENDING,
            ApprovalStatus.REJECTED,
            decided_by=approver.id,
            decided_at=self._clock(),
        )
        return await self._reload(record)

    async def cancel(self, tenant_id: str, approval_id: str) -> bool:
        """Reject a pending request without an approver (e.g. its session was killed)."""
        record = await self._load(tenant_id, approval_id)
        if record is None:
            return False
        try:
            await self._transition(record, ApprovalStatus.PENDING, ApprovalStatus.REJECTED)
        except ApprovalError:
            return False
        return True

    async def finish(self, approval_id: str, status: ApprovalStatus, result: Any) -> None:  # noqa: ANN401
        async with self._sessions() as db, db.begin():
            await db.execute(
                update(ApprovalRecord)
                .where(
                    ApprovalRecord.id == approval_id,
                    ApprovalRecord.status == ApprovalStatus.APPROVED,
                )
                .values(status=status, result=result)
            )

    # --- internals -------------------------------------------------------------------

    def _expired(self, record: ApprovalRecord) -> bool:
        return self._clock() >= record.expires_at

    async def _load(self, tenant_id: str, approval_id: str) -> ApprovalRecord | None:
        async with self._sessions() as db:
            return await db.scalar(
                select(ApprovalRecord).where(
                    ApprovalRecord.id == approval_id, ApprovalRecord.tenant_id == tenant_id
                )
            )

    async def _reload(self, record: ApprovalRecord) -> ApprovalRecord:
        fresh = await self._load(record.tenant_id, record.id)
        if fresh is None:  # pragma: no cover - rows are never deleted
            raise ApprovalError(404, "approval_not_found", "approval not found")
        return fresh

    async def _decidable(self, approver: Principal, approval_id: str) -> ApprovalRecord:
        record = await self.get(approver.tenant_id, approval_id)
        if record is None:
            raise ApprovalError(404, "approval_not_found", "approval not found")
        if record.requester_id == approver.id:
            raise ApprovalError(403, "self_approval_forbidden", "requesters cannot approve")
        if record.status == ApprovalStatus.EXPIRED:
            raise ApprovalError(410, "approval_expired", "approval request has expired")
        if record.status != ApprovalStatus.PENDING:
            raise ApprovalError(409, "approval_already_decided", f"approval is {record.status}")
        return record

    async def _transition(
        self,
        record: ApprovalRecord,
        expected: ApprovalStatus,
        target: ApprovalStatus,
        **values: Any,  # noqa: ANN401
    ) -> None:
        async with self._sessions() as db, db.begin():
            result = await db.execute(
                update(ApprovalRecord)
                .where(
                    ApprovalRecord.id == record.id,
                    ApprovalRecord.tenant_id == record.tenant_id,
                    ApprovalRecord.status == expected,
                )
                .values(status=target, **values)
            )
        if result.rowcount != 1:  # type: ignore[attr-defined]
            raise ApprovalError(409, "approval_already_decided", "approval was already decided")
