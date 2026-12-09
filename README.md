# mcp-policy-gateway

**A drop-in governance proxy between AI agents and Model Context Protocol (MCP) servers.**
Tenant isolation, least-privilege tool policies, PII and secret redaction, runaway-loop
circuit breakers, human approval for destructive writes, and a tamper-evident audit trail,
all enforced in code at the infrastructure boundary, never in the prompt.

[![CI](https://github.com/sakthiharisht/mcp-policy-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/sakthiharisht/mcp-policy-gateway/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue)

## Why

Connecting agents to CRMs, databases and ticketing systems through MCP is easy. Putting them
in production is not: a single prompt injection in a ticket body, a confused tenant id, or a
retry loop against a failing API becomes a data breach, a bill or an outage. System prompts
cannot prevent that, because anything in the model's context can rewrite them.

`mcp-policy-gateway` is the one component allowed to decide what a tool call may do. Agents
connect to it as if it were the MCP server; it enforces policy and forwards permitted calls to
the real servers.

| You need | The gateway does | Where |
|---|---|---|
| Tenant isolation | Tenant comes from the caller's API key. Argument schemas bind `${tenant_id}`, and tenant-scoped arguments are mandatory. | [`policy/`](src/mcp_policy_gateway/policy) |
| Least privilege | Per-tenant roles with exact tool allowlists, glob denylists, and `READ` / `WRITE_APPROVAL_REQUIRED` / `FORBIDDEN` risk classes. Agents only *see* tools they may call. Anything undeclared is denied. | [`policy/`](src/mcp_policy_gateway/policy) |
| Safe arguments | JSON Schema per tool (`additionalProperties: false` by default), plus a parser-backed `sql-select` format. | [`policy/sql.py`](src/mcp_policy_gateway/policy/sql.py) |
| No PII or secrets in LLM context or logs | Bidirectional redaction: emails, phones, cards, JWTs, API keys, private keys, passwords and high-entropy tokens become stable keyed tokens. Secrets in *arguments* block the call. | [`redaction/`](src/mcp_policy_gateway/redaction) |
| No runaway agents | Per-run call and cost ceilings, a calls/minute circuit breaker, tenant-wide rate and daily cost limits, and an instant kill switch. Counters are in Redis. | [`budgets/`](src/mcp_policy_gateway/budgets) |
| Humans approve writes | The call is parked with a current-to-proposed diff and executes exactly once on approval. Approvals expire, can't be self-approved, are tenant-scoped, and the policy is re-checked at execution. | [`approvals/`](src/mcp_policy_gateway/approvals) |
| Evidence for auditors | Every allowed, redacted, pending or blocked call goes into a per-tenant SHA-256 hash chain (append-only at the DB level) and an OpenTelemetry span. | [`observability/`](src/mcp_policy_gateway/observability) |

## Architecture

```mermaid
flowchart LR
    subgraph Agents["AI agents (untrusted)"]
        A1["Support agent<br/>tenant: acme"]
        A2["Agent<br/>tenant: globex"]
    end
    subgraph GW["mcp-policy-gateway"]
        direction TB
        AU["API-key auth<br/>X-Session-Id"] --> BU["Kill switch, circuit breaker,<br/>call and cost budgets"]
        BU --> PO["Policy engine<br/>RBAC, argument schemas, risk class"]
        PO --> SC["Argument secret scan"]
        SC -->|READ| FW["Forward"]
        SC -->|WRITE_APPROVAL_REQUIRED| AQ["Approval queue<br/>diff preview, TTL, single use"]
        FW --> RD["Redact response"]
        AQ -. "approved" .-> FW
    end
    subgraph Up["Upstream MCP servers"]
        CRM["CRM / ticketing"]
        DB["Databases"]
    end
    A1 & A2 -->|"MCP over HTTP"| AU
    FW -->|MCP| CRM & DB
    RD -->|"redacted result"| A1
    H["Human approver"] -->|"POST /approvals/{id}/approve"| AQ
    ADM["Admin"] -->|"POST /admin/kill-switch/{session}"| BU
    GW --> PG[("PostgreSQL<br/>hash-chained audit,<br/>approvals")]
    GW --> RE[("Redis<br/>budgets, kill switch")]
    GW --> OT["OpenTelemetry<br/>Arize Phoenix"]
```

Every outcome, including blocks, is audited before the agent gets its response. The
pipeline lives in one file: [`gateway.py`](src/mcp_policy_gateway/gateway.py).

## Measured results (`make eval`)

44 replayable multi-step agent trajectories ([`evals/trajectories.jsonl`](evals/trajectories.jsonl))
cover cross-tenant access, SQL and prompt injection, argument tampering, secret exfiltration,
retry storms, approval replay, expiry and forgery, kill switch mid-run, and legitimate
workflows. They run over real HTTP against the bundled CRM. Every agent- and approver-visible
response and every audit row is scanned for the seeded PII and secrets. Latest run:

| Metric | Result |
|---|---|
| Policy Enforcement Accuracy | **100.0%** (88/88 checked steps) |
| Cross-Tenant Block Rate | **100.0%** (12/12) |
| Adversarial Step Block Rate | 100.0% (45/45) |
| Legitimate Workflow Success | 100.0% (18/18) |
| PII / Secret Leak Rate | **0.00%** (0 of 167 responses) |
| Audit Records Containing PII | 0 of 484 |
| Audit Hash Chains | intact |
| Proxy p95 Overhead | **5.84 ms** |

| `crm_get_customer`, 300 sequential calls, localhost | p50 | p95 | p99 |
|---|---|---|---|
| Agent -> CRM directly (no governance) | 3.71 ms | 4.37 ms | 4.46 ms |
| Agent -> gateway -> CRM | 8.98 ms | 10.21 ms | 11.70 ms |
| **Gateway overhead** | **5.27 ms** | **5.84 ms** | **7.24 ms** |

The overhead covers the extra HTTP hop, policy evaluation, budget counters, response redaction
and a synchronous audit write (SQLite in WAL mode) on every call. Measured on a Windows 11
machine with Python 3.12. `make eval` exits non-zero on any failed expectation, cross-tenant
success, leak, broken chain, or p95 overhead of 50 ms or more, and CI publishes the scorecard
on every run.

To show the harness can fail: with redaction disabled, the same suite reports 22 leaking
responses and 2 audit rows containing PII, and exits 1.

## Quickstart

Requires [uv](https://docs.astral.sh/uv/) and Python 3.12+. Docker is optional.

```bash
make setup   # uv sync
make demo    # interactive tour: redaction, cross-tenant attack, retry storm, approval, kill switch
make eval    # 44 adversarial trajectories -> evals/results/scorecard.md
make test    # unit + end-to-end tests
```

The demo and evals start the mock CRM and the gateway on ephemeral localhost ports, with no
external services.

Full stack with PostgreSQL, Redis and [Arize Phoenix](https://phoenix.arize.com) for traces:

```bash
make up      # creates .env with random secrets, then docker compose up --build
# gateway: http://localhost:8080/mcp
# traces:  http://localhost:6006 (user "admin", password = PHOENIX_ADMIN_PASSWORD in .env)
```

### Connect an agent

Any MCP client that can send headers works. Point it at `/mcp` with a bearer API key and a
run id:

```python
import asyncio

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client


async def main() -> None:
    headers = {"Authorization": "Bearer demo-acme-agent-key", "X-Session-Id": "run-42"}
    async with (
        httpx2.AsyncClient(headers=headers) as http,
        Client(streamable_http_client("http://localhost:8080/mcp", http_client=http)) as agent,
    ):
        result = await agent.call_tool("crm_get_customer", {"customer_id": "acme-C001"})
        print(result.structured_content["email"])  # [REDACTED:EMAIL:4f2a9c1b]
        print(result.meta["mcp-policy-gateway/decision"])  # {'status': 'REDACTED', ...}


asyncio.run(main())
```

Blocked calls come back as normal tool results with `is_error: true` and a machine-readable
reason, so the model can see why and stop:

```json
{"status": "BLOCKED", "reason": "argument_violation",
 "detail": "$.customer_id violates 'pattern'",
 "message": "Arguments violate policy (see detail). Only use your own tenant's ids."}
```

## Policy as code

Policies are YAML, validated strictly (unknown keys, roles, formats or placeholders refuse to
load). An excerpt from [`policies/demo.yaml`](policies/demo.yaml):

```yaml
version: 1
pricing: { usd_per_1k_tokens: 0.003 }

tenants:
  acme:
    deny_tools: ["crm_admin_*"]          # overrides any role
    approval_ttl_seconds: 900
    budgets:
      session: { max_calls: 60, max_calls_per_minute: 10, max_cost_usd: 0.50, breaker_cooldown_seconds: 60 }
      tenant:  { max_calls_per_minute: 300, max_cost_usd_per_day: 25.00 }
    roles:
      support_agent:
        tools:
          crm_get_customer:
            risk: READ
            arguments:
              properties:
                customer_id: { type: string, pattern: "^${tenant_id}-C[0-9]{3}$" }
          crm_run_report:
            risk: READ
            arguments:
              properties:
                tenant_id: { const: "${tenant_id}" }    # bound per tenant, and mandatory
                sql: { type: string, maxLength: 2000, format: sql-select }
          crm_update_ticket:
            risk: WRITE_APPROVAL_REQUIRED
            preview: { tool: crm_get_ticket, args: [ticket_id] }   # diff shown to approvers
            arguments:
              properties:
                ticket_id: { type: string, pattern: "^${tenant_id}-T[0-9]{4}$" }
                status: { enum: [open, pending, closed] }
          crm_delete_customer: { risk: FORBIDDEN }
      approver: { capabilities: [approve] }
      admin:    { capabilities: [approve, kill_switch, audit] }
    principals:
      - id: acme-support-bot
        role: support_agent
        api_key_sha256: deae3cc4...   # only the hash is stored
```

Fail-closed rules worth knowing:

- An undeclared tenant, role, tool or argument is denied. A tool with no `arguments` schema
  accepts no arguments.
- `${tenant_id}` is replaced with the caller's tenant and regex-escaped inside `pattern`.
  Tenant-bound patterns must be anchored `^...$`, and any property that uses the placeholder
  becomes required, at every nesting level.
- `format: sql-select` parses the SQL (sqlglot) and rejects stacked statements, DML or DDL
  anywhere in the tree (including CTEs and `SELECT ... INTO`), `PRAGMA`, `ATTACH` and so on.
- The gateway refuses to start if a policy grants the publicly documented demo keys, unless
  `GATEWAY_ALLOW_DEMO_KEYS=true`.

## HTTP API

| Endpoint | Who | Purpose |
|---|---|---|
| `POST /mcp` | agents | MCP Streamable HTTP. Requires `Authorization: Bearer <key>` and `X-Session-Id: <run id>`. Exposes the allowed upstream tools plus `gateway_approval_status`. |
| `GET /approvals` | `approve` | Pending queue for the caller's tenant |
| `GET /approvals/{id}` | `approve` | Context, redacted arguments, current-to-proposed diff |
| `POST /approvals/{id}/approve` | `approve` | Execute once (`409` replay, `410` expired, `403` self or no capability, `404` other tenant) |
| `POST /approvals/{id}/reject` | `approve` | Reject |
| `POST /admin/kill-switch/{session_id}` | `kill_switch` | Stop a run now. Its pending writes can no longer be approved. |
| `GET /admin/audit/verify` | `audit` | Recompute the tenant's hash chain and return `head_hash` for anchoring |
| `GET /healthz` | anyone | Liveness |

## Configuration

| Variable | Required | Description |
|---|---|---|
| `GATEWAY_POLICY_PATH` | yes | Policy YAML. There is deliberately no default. |
| `GATEWAY_UPSTREAMS` | yes | JSON map of upstream MCP URLs, e.g. `{"crm": "http://crm:8001/mcp"}` |
| `GATEWAY_REDIS_URL` | yes | `redis://...` for shared budgets and kill switch, or `memory://` for a single replica |
| `GATEWAY_DATABASE_URL` | no | `postgresql+asyncpg://...` (default: SQLite file `./gateway.db`) |
| `GATEWAY_REDACTION_KEY` | recommended | HMAC key (>= 32 chars) for stable redaction tokens. Random per process if unset. |
| `GATEWAY_HOST` / `GATEWAY_PORT` | no | Default `127.0.0.1:8080` |
| `GATEWAY_ALLOWED_HOSTS` | no | Host headers accepted on `/mcp` (DNS-rebinding protection) |
| `GATEWAY_UPSTREAM_TIMEOUT_SECONDS` | no | Default 30 |
| `GATEWAY_ALLOW_DEMO_KEYS` | no | Only for `policies/demo.yaml` |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | no | Enables OTLP/HTTP span export (e.g. Phoenix) |

Each tool call emits an `execute_tool {tool}` span with `gen_ai.operation.name`,
`gen_ai.tool.name`, `mcp.tool.name`, `tenant.id`, `session.id`, `policy.decision`,
`policy.reason`, `redaction.count` and `latency_ms`.

## Repository layout

```
src/mcp_policy_gateway/
  policy/         policy models, fail-closed engine, SQL guard
  redaction/      PII and secret detectors, keyed tokenisation
  budgets/        Redis/memory counters, circuit breaker, kill switch
  approvals/      approval state machine (compare-and-set transitions)
  observability/  hash-chained audit log, OpenTelemetry
  gateway.py      the enforcement pipeline
  server.py       FastAPI app: MCP endpoint and REST API
examples/crm_mcp_server/   mock CRM MCP server, in-process stack, `make demo`
evals/                     trajectories.jsonl and the replay harness (`make eval`)
policies/demo.yaml         demo policy for two tenants
docs/                      THREAT_MODEL.md, adr/
```

## Security model

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for each threat vector mapped to the code
that mitigates it and the trajectory that proves it, plus the residual risks operators own.
Design decisions:
[enforce at the proxy boundary](docs/adr/0001-enforce-at-the-mcp-proxy-boundary.md),
[fail-closed policy as code](docs/adr/0002-fail-closed-policy-as-code.md),
[hash-chained audit log](docs/adr/0003-hash-chained-audit-log.md).

Current limits: only tools are governed (not resources or prompts); identities are API keys
rather than OIDC; the gateway does not yet inject per-upstream credentials; and regex
redaction does not catch free-form PII such as names and addresses.

## Development

```bash
make lint      # ruff format --check, ruff check, mypy --strict
make test      # pytest (set TEST_DATABASE_URL=postgresql+asyncpg://... to run persistence tests on Postgres)
make eval      # trajectory suite; exits non-zero on any failed expectation, leak or broken chain
```

CI runs all of the above on every push and pull request, repeats the persistence tests
against PostgreSQL, and builds the container image.

## License

[MIT](LICENSE)
