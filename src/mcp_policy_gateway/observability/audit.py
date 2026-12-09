"""Tamper-evident audit log: one SHA-256 hash chain per tenant.

Each record's hash covers its own fields plus the previous record's hash, so editing,
deleting or reordering any record breaks every later link. ``UNIQUE(tenant_id, seq)``
stops two writers (or two replicas) from forking the chain; the loser retries. Database
triggers additionally reject UPDATE/DELETE. Truncating the tail is only detectable against
an externally anchored head hash, which ``verify`` returns for that purpose.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from mcp_policy_gateway.db import AuditRecord

GENESIS_HASH = "0" * 64
_MAX_APPEND_ATTEMPTS = 8


@dataclass(frozen=True, slots=True)
class AuditEntry:
    tenant_id: str
    session_id: str
    principal_id: str
    tool: str
    decision: str
    reason: str
    arguments: Any  # must already be redacted
    redaction_count: int
    latency_ms: float
    approval_id: str | None = None


@dataclass(frozen=True, slots=True)
class ChainVerification:
    ok: bool
    records: int
    first_bad_seq: int | None
    head_hash: str | None


def _hashed_fields(record: AuditRecord) -> dict[str, Any]:
    return {
        "tenant_id": record.tenant_id,
        "seq": record.seq,
        "ts": record.ts,
        "session_id": record.session_id,
        "principal_id": record.principal_id,
        "tool": record.tool,
        "decision": record.decision,
        "reason": record.reason,
        "arguments": record.arguments,
        "redaction_count": record.redaction_count,
        "latency_ms": record.latency_ms,
        "approval_id": record.approval_id,
    }


def compute_hash(prev_hash: str, fields: dict[str, Any]) -> str:
    canonical = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((prev_hash + canonical).encode()).hexdigest()


class AuditLog:
    def __init__(
        self, sessions: async_sessionmaker[AsyncSession], clock: Callable[[], float] = time.time
    ) -> None:
        self._sessions = sessions
        self._clock = clock
        self._lock = asyncio.Lock()  # avoids needless retries within one process

    async def append(self, entry: AuditEntry) -> AuditRecord:
        async with self._lock:
            for attempt in range(_MAX_APPEND_ATTEMPTS - 1):
                try:
                    return await self._append_once(entry)
                except IntegrityError:  # another writer took this seq; re-read the head
                    await asyncio.sleep(0.005 * (attempt + 1))
            return await self._append_once(entry)

    async def _append_once(self, entry: AuditEntry) -> AuditRecord:
        async with self._sessions() as db, db.begin():
            head = (
                await db.execute(
                    select(AuditRecord.seq, AuditRecord.hash)
                    .where(AuditRecord.tenant_id == entry.tenant_id)
                    .order_by(AuditRecord.seq.desc())
                    .limit(1)
                )
            ).first()
            seq, prev_hash = (head.seq + 1, head.hash) if head else (1, GENESIS_HASH)
            record = AuditRecord(
                **asdict(entry) | {"latency_ms": round(entry.latency_ms, 3)},
                seq=seq,
                ts=round(self._clock(), 6),
                prev_hash=prev_hash,
            )
            record.hash = compute_hash(prev_hash, _hashed_fields(record))
            db.add(record)
        return record

    async def verify(self, tenant_id: str) -> ChainVerification:
        expected_prev, expected_seq, count = GENESIS_HASH, 1, 0
        async with self._sessions() as db:
            rows = await db.stream_scalars(
                select(AuditRecord)
                .where(AuditRecord.tenant_id == tenant_id)
                .order_by(AuditRecord.seq)
                .execution_options(yield_per=500)
            )
            async for record in rows:
                intact = (
                    record.seq == expected_seq
                    and record.prev_hash == expected_prev
                    and record.hash == compute_hash(record.prev_hash, _hashed_fields(record))
                )
                if not intact:
                    return ChainVerification(
                        ok=False, records=count, first_bad_seq=record.seq, head_hash=None
                    )
                expected_prev, expected_seq, count = record.hash, expected_seq + 1, count + 1
        return ChainVerification(
            ok=True, records=count, first_bad_seq=None, head_hash=expected_prev if count else None
        )
