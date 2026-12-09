# ADR 0001: Enforce governance at the MCP proxy boundary

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

Agents reach enterprise systems through MCP servers. Governance could live in three places:
the system prompt ("never read another tenant's data"), each MCP server, or a proxy between
agents and servers. Prompts are not a control: the model's context can be rewritten by any
tool output (indirect prompt injection). Re-implementing tenancy, approvals and redaction
inside every MCP server multiplies effort and drift, and many servers are third-party.

## Decision

Run a standalone MCP-to-MCP proxy. Agents speak MCP (Streamable HTTP) to the gateway, and the
gateway speaks MCP to upstreams. Every `tools/call` goes through one pipeline in
`gateway.py`: authenticate, check kill switch and budgets, evaluate policy, scan arguments,
queue for approval or forward, redact the response, charge cost, audit, trace. The gateway
uses the low-level `mcp.server.Server` because the tool list depends on the caller.
Stateless HTTP with JSON responses keeps replicas interchangeable; shared state lives in
Postgres and Redis.

## Consequences

- One enforcement point that the model cannot reason its way around, and one place to audit.
- Upstreams can stay naive (the demo CRM trusts every argument on purpose), but they must not
  be reachable except through the gateway.
- An extra network hop: measured at about 5 ms p95 on localhost in `make eval`, including a
  synchronous audit write.
- The gateway only governs tools. Resources and prompts are not proxied in v0.1.
