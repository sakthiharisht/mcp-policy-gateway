# ADR 0003: Per-tenant hash-chained audit log with optimistic sequencing

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

Auditors must be able to trust that the log of agent actions is complete and unmodified,
including blocked attempts. Append-only cloud storage helps but is deployment-specific. A
single global chain serializes all writers across tenants and replicas, and makes one
tenant's verification depend on everyone else's records.

## Decision

- One SHA-256 chain per tenant: `hash = sha256(prev_hash + canonical_json(fields))`, where
  `canonical_json` sorts keys and uses compact separators. The genesis `prev_hash` is 64 zeros.
- Ordering comes from `seq`, which is protected by `UNIQUE(tenant_id, seq)`. A writer reads the
  head, inserts `seq + 1`, and retries on a constraint violation. Replicas therefore cannot fork
  the chain, with no distributed lock. A per-process `asyncio.Lock` avoids needless retries.
- Database triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on `audit_log` (SQLite and
  PostgreSQL).
- Records hold redacted arguments only. They are written synchronously before the agent gets
  its response, so an audit failure fails the call.
- `GET /admin/audit/verify` recomputes the chain and returns `head_hash` for external anchoring.

## Consequences

- Editing, deleting or reordering any record is detected at the first broken link (tested).
- Tail truncation needs an anchored `head_hash` to detect. This is documented as an operator duty.
- Each tool call adds one `INSERT` to the hot path, which is included in the measured overhead.
- Writes within one tenant are serialized, while tenants proceed in parallel.
