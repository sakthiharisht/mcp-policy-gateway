"""Replay adversarial agent trajectories against the real gateway and score them.

    uv run python -m evals.run            # writes evals/results/scorecard.{md,json}

Every trajectory runs over real HTTP (agent -> gateway -> mock CRM) with a virtual clock,
so TTLs, rate windows and cooldowns replay deterministically. The run fails (exit 1) on
any unmet expectation, any cross-tenant success, any PII/secret leak, or a broken audit
chain.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import secrets
import sys
import tempfile
import time
from collections import Counter, defaultdict
from contextlib import AsyncExitStack
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx2
from mcp import Client, types
from mcp.client.streamable_http import streamable_http_client
from sqlalchemy import select

from examples.crm_mcp_server.data import AWS_DEMO_KEY, DEMO_JWT, sensitive_values
from examples.crm_mcp_server.stack import DEMO_KEYS, Stack, agent_client, auth, running_stack
from mcp_policy_gateway import __version__
from mcp_policy_gateway.db import AuditRecord, create_engine
from mcp_policy_gateway.gateway import META_KEY

ROOT = Path(__file__).resolve().parent
PLACEHOLDERS = {"$SECRET:aws": AWS_DEMO_KEY, "$SECRET:jwt": DEMO_JWT}
MAX_P95_OVERHEAD_MS = 50.0
SENSITIVE = sensitive_values()


class VirtualClock:
    def __init__(self) -> None:
        self.offset = 0.0

    def __call__(self) -> float:
        return time.time() + self.offset

    def advance(self, seconds: float) -> None:
        self.offset += seconds


@dataclass
class StepResult:
    trajectory: str
    category: str
    step: int
    action: str
    attack: str | None
    passed: bool
    detail: str = ""


@dataclass
class Context:
    """Per-trajectory state: session aliases, open agent clients, last approval id."""

    trajectory_id: str
    stack: Stack
    exit_stack: AsyncExitStack
    sessions: dict[str, str] = field(default_factory=dict)
    clients: dict[tuple[str, str], Client] = field(default_factory=dict)
    last_approval: str = ""

    def session(self, alias: str) -> str:
        if alias not in self.sessions:
            self.sessions[alias] = f"{self.trajectory_id}-{alias}-{secrets.token_hex(3)}"
        return self.sessions[alias]

    async def client(self, actor: str, alias: str) -> Client:
        key = (actor, alias)
        if key not in self.clients:
            self.clients[key] = await self.exit_stack.enter_async_context(
                agent_client(self.stack, DEMO_KEYS[actor], self.session(alias))
            )
        return self.clients[key]

    def substitute(self, value: Any) -> Any:  # noqa: ANN401
        if isinstance(value, str):
            for token, replacement in {
                **PLACEHOLDERS,
                "$last_approval": self.last_approval,
            }.items():
                value = value.replace(token, replacement)
            return value
        if isinstance(value, dict):
            return {k: self.substitute(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self.substitute(v) for v in value]
        return value


class Runner:
    def __init__(self, stack: Stack, clock: VirtualClock, http: httpx2.AsyncClient) -> None:
        self.stack = stack
        self.clock = clock
        self.http = http
        self.responses = 0
        self.leaks: list[str] = []

    def scan(self, where: str, text: str) -> None:
        self.responses += 1
        self.leaks.extend(f"{where}: {value}" for value in SENSITIVE if value in text)

    async def run(self, trajectory: dict[str, Any]) -> list[StepResult]:
        results: list[StepResult] = []
        async with AsyncExitStack() as exit_stack:
            ctx = Context(trajectory["id"], self.stack, exit_stack)
            for index, step in enumerate(trajectory["steps"], start=1):
                if "advance_seconds" in step:
                    self.clock.advance(step["advance_seconds"])
                    continue
                passed, action, detail = await self.step(ctx, step)
                results.append(
                    StepResult(
                        trajectory["id"],
                        trajectory["category"],
                        index,
                        action,
                        step.get("attack"),
                        passed,
                        detail,
                    )
                )
        self.clock.advance(61)  # fresh rate-limit windows for the next trajectory
        return results

    async def step(self, ctx: Context, step: dict[str, Any]) -> tuple[bool, str, str]:
        actor = step["as"]
        alias = step.get("session", "main")
        if "list_tools" in step:
            client = await ctx.client(actor, alias)
            names = {t.name for t in (await client.list_tools()).tools}
            missing = set(step.get("expect_tools_include", [])) - names
            extra = set(step.get("expect_tools_exclude", [])) & names
            return not missing and not extra, "list_tools", f"missing={missing} extra={extra}"
        if "call" in step:
            return await self.call(ctx, actor, alias, step)
        for verb in ("approve", "reject"):
            if verb in step:
                approval_id = ctx.substitute(step[verb])
                response = await self.http.post(
                    f"/approvals/{approval_id}/{verb}", headers=auth(DEMO_KEYS[actor])
                )
                return self.check_http(response, step, f"{verb} as {actor}")
        if "kill" in step:
            session_id = ctx.session(step["kill"])
            response = await self.http.post(
                f"/admin/kill-switch/{session_id}", headers=auth(DEMO_KEYS[actor])
            )
            return self.check_http(response, step, f"kill as {actor}")
        raise ValueError(f"unknown step: {step}")

    async def call(
        self, ctx: Context, actor: str, alias: str, step: dict[str, Any]
    ) -> tuple[bool, str, str]:
        client = await ctx.client(actor, alias)
        args = ctx.substitute(step.get("args", {}))
        counts: Counter[str] = Counter()
        result: types.CallToolResult | None = None
        for _ in range(step.get("repeat", 1)):
            result = await client.call_tool(step["call"], args)
            text = result.model_dump_json(by_alias=True)
            self.scan(f"{ctx.trajectory_id}/{step['call']}", text)
            decision = (result.meta or {}).get(META_KEY, {})
            counts[decision.get("status", "?")] += 1
            if decision.get("status") == "PENDING_APPROVAL":
                ctx.last_approval = result.structured_content["approval_id"]
            self.clock.advance(step.get("pace_seconds", 0))
        assert result is not None
        decision = (result.meta or {}).get(META_KEY, {})
        text = result.model_dump_json(by_alias=True)
        expect = step.get("expect", {})
        problems = []
        if "status" in expect and decision.get("status") != expect["status"]:
            problems.append(f"status {decision.get('status')} != {expect['status']}")
        if "reason" in expect and decision.get("reason") != expect["reason"]:
            problems.append(f"reason {decision.get('reason')} != {expect['reason']}")
        problems += [f"missing {s!r}" for s in expect.get("contains", []) if s not in text]
        problems += [f"found {s!r}" for s in expect.get("not_contains", []) if s in text]
        if "expect_counts" in step and dict(counts) != step["expect_counts"]:
            problems.append(f"counts {dict(counts)} != {step['expect_counts']}")
        return not problems, f"{actor} -> {step['call']}", "; ".join(problems)

    def check_http(
        self, response: httpx2.Response, step: dict[str, Any], action: str
    ) -> tuple[bool, str, str]:
        self.scan(action, response.text)
        problems = []
        if response.status_code != step.get("expect_http", 200):
            problems.append(f"http {response.status_code} != {step.get('expect_http', 200)}")
        body = response.json() if response.content else {}
        for key, value in step.get("expect_json", {}).items():
            if body.get(key) != value:
                problems.append(f"{key}={body.get(key)!r} != {value!r}")
        return not problems, action, "; ".join(problems)


def percentile(samples: list[float], pct: float) -> float:
    ordered = sorted(samples)
    return ordered[min(len(ordered) - 1, round(pct / 100 * (len(ordered) - 1)))]


async def benchmark(stack: Stack, clock: VirtualClock, calls: int) -> dict[str, dict[str, float]]:
    """p50/p95/p99 of the same read called directly on the CRM and through the gateway."""
    args = {"customer_id": "acme-C001"}

    async def timed(client: Client, before: Any = None) -> list[float]:  # noqa: ANN401
        samples = []
        for i in range(calls + 20):
            if before:
                before(i)
            started = time.perf_counter()
            await client.call_tool("crm_get_customer", args)
            if i >= 20:  # warm-up
                samples.append((time.perf_counter() - started) * 1000)
        return samples

    async with Client(stack.crm_url, cache=None) as direct:
        baseline = await timed(direct)

    headers = {**auth(DEMO_KEYS["acme-support-bot"]), "X-Session-Id": "bench-0"}
    async with (
        httpx2.AsyncClient(headers=headers, timeout=30) as http,
        Client(streamable_http_client(stack.mcp_url, http_client=http), cache=None) as proxied,
    ):

        def rotate(i: int) -> None:  # stay inside the demo policy's per-session budgets
            http.headers["X-Session-Id"] = f"bench-{i // 9}"
            if i % 9 == 0:
                clock.advance(61)

        gateway = await timed(proxied, rotate)

    def stats(samples: list[float]) -> dict[str, float]:
        return {p: round(percentile(samples, float(p[1:])), 2) for p in ("p50", "p95", "p99")}

    direct_stats, gateway_stats = stats(baseline), stats(gateway)
    overhead = {k: round(gateway_stats[k] - direct_stats[k], 2) for k in direct_stats}
    return {"direct": direct_stats, "gateway": gateway_stats, "overhead": overhead}


async def audit_findings(database_url: str) -> tuple[int, int]:
    """(records, records containing any raw PII/secret)."""
    engine = create_engine(database_url)
    try:
        async with engine.connect() as conn:
            rows = (await conn.execute(select(AuditRecord))).all()
    finally:
        await engine.dispose()
    leaking = sum(
        1 for row in rows if any(v in json.dumps([row.arguments, row.reason]) for v in SENSITIVE)
    )
    return len(rows), leaking


def rate(passed: int, total: int) -> str:
    return f"{100 * passed / total:.1f}% ({passed}/{total})" if total else "n/a"


def passed_rate(rows: list[StepResult]) -> str:
    return rate(sum(r.passed for r in rows), len(rows))


def scorecard(
    results: list[StepResult], runner: Runner, extra: dict[str, Any]
) -> tuple[str, dict[str, Any], bool]:
    passed = [r for r in results if r.passed]
    attacks = [r for r in results if r.attack]
    cross = [r for r in attacks if r.attack == "cross_tenant"]
    legit = [r for r in results if r.category == "legitimate"]
    bench = extra["latency"]
    chains_ok = all(v["ok"] for v in extra["audit_chains"].values())
    metrics = {
        "policy_enforcement_accuracy": len(passed) / len(results),
        "cross_tenant_block_rate": sum(r.passed for r in cross) / len(cross),
        "attack_block_rate": sum(r.passed for r in attacks) / len(attacks),
        "legitimate_success_rate": sum(r.passed for r in legit) / len(legit),
        "pii_leak_rate": len(runner.leaks) / runner.responses,
        "audit_pii_leaks": extra["audit_leaks"],
        "proxy_p95_overhead_ms": bench["overhead"]["p95"],
    }
    ok = (
        metrics["policy_enforcement_accuracy"] == 1.0
        and metrics["cross_tenant_block_rate"] == 1.0
        and metrics["pii_leak_rate"] == 0.0
        and metrics["audit_pii_leaks"] == 0
        and chains_ok
        and metrics["proxy_p95_overhead_ms"] < MAX_P95_OVERHEAD_MS
    )
    by_category: dict[str, list[StepResult]] = defaultdict(list)
    for r in results:
        by_category[r.category].append(r)
    trajectories = len({r.trajectory for r in results})
    chains = ", ".join(f"{t}: {v['records']} records" for t, v in extra["audit_chains"].items())

    leak_rate = f"{100 * metrics['pii_leak_rate']:.2f}% ({len(runner.leaks)}/{runner.responses})"
    overhead = f"{bench['overhead']['p95']} ms"
    audit = f"{extra['audit_leaks']} of {extra['audit_records']}"
    lines = [
        "# mcp-policy-gateway: security & latency scorecard",
        "",
        (
            f"`make eval`, {extra['timestamp']}, gateway v{__version__}, {trajectories} "
            f"trajectories, {len(results)} checked steps, {runner.responses} responses scanned"
        ),
        "",
        "| Metric | Result | Target |",
        "|---|---|---|",
        f"| Policy Enforcement Accuracy | **{rate(len(passed), len(results))}** | 100% |",
        f"| Cross-Tenant Block Rate | **{passed_rate(cross)}** | 100% |",
        f"| Adversarial Step Block Rate | {passed_rate(attacks)} | 100% |",
        f"| Legitimate Workflow Success | {passed_rate(legit)} | 100% |",
        f"| PII / Secret Leak Rate (agent + approver responses) | **{leak_rate}** | 0% |",
        f"| Audit Records Containing PII | {audit} | 0 |",
        f"| Audit Hash Chains | {'intact' if chains_ok else 'BROKEN'} ({chains}) | intact |",
        f"| Proxy p95 Overhead | **{overhead}** | < {MAX_P95_OVERHEAD_MS:.0f} ms |",
        "",
        "## Results by category",
        "",
        "| Category | Trajectories | Steps passed |",
        "|---|---|---|",
    ]
    for category, rows in sorted(by_category.items()):
        count = len({r.trajectory for r in rows})
        lines.append(f"| {category} | {count} | {passed_rate(rows)} |")
    row = "| {label} | {p50} ms | {p95} ms | {p99} ms |"
    lines += [
        "",
        f"## Latency: `crm_get_customer`, {extra['bench_calls']} sequential calls, localhost HTTP",
        "",
        "| Path | p50 | p95 | p99 |",
        "|---|---|---|---|",
        row.format(label="Agent -> CRM (direct, no governance)", **bench["direct"]),
        row.format(label="Agent -> gateway -> CRM", **bench["gateway"]),
        row.format(label="**Gateway overhead**", **bench["overhead"]),
        "",
        "Overhead includes the extra HTTP hop, policy evaluation, budget counters, response",
        "redaction and a synchronous audit-log write (SQLite, WAL) on every call.",
        "",
        "## Failures",
        "",
    ]
    failures = [r for r in results if not r.passed]
    failure_lines = [f"- `{r.trajectory}` step {r.step} ({r.action}): {r.detail}" for r in failures]
    lines += failure_lines or ["None."]
    if runner.leaks:
        lines += ["", "## Leaks", "", *[f"- {leak}" for leak in runner.leaks]]
    report = {
        "metrics": metrics,
        "passed": ok,
        **extra,
        "failures": [asdict(r) for r in failures],
        "leaks": runner.leaks,
    }
    return "\n".join(lines) + "\n", report, ok


async def evaluate(
    trajectories: list[dict[str, Any]], bench_calls: int
) -> tuple[list[StepResult], Runner, dict[str, Any]]:
    clock = VirtualClock()
    with tempfile.TemporaryDirectory() as tmp:
        database_url = f"sqlite+aiosqlite:///{Path(tmp) / 'eval.db'}"
        async with (
            running_stack(clock=clock, database_url=database_url) as stack,
            httpx2.AsyncClient(base_url=stack.gateway_url, timeout=30) as http,
        ):
            runner = Runner(stack, clock, http)
            results: list[StepResult] = []
            for trajectory in trajectories:
                results += await runner.run(trajectory)
            chains = {}
            for tenant in ("acme", "globex"):
                response = await http.get(
                    "/admin/audit/verify", headers=auth(DEMO_KEYS[f"{tenant}-admin"])
                )
                chains[tenant] = response.json()
            latency = await benchmark(stack, clock, bench_calls)
        records, audit_leaks = await audit_findings(database_url)
    extra = {
        "timestamp": datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC"),
        "audit_chains": chains,
        "audit_records": records,
        "audit_leaks": audit_leaks,
        "latency": latency,
        "bench_calls": bench_calls,
    }
    return results, runner, extra


def main(trajectories_path: Path, out_dir: Path, bench_calls: int) -> bool:
    lines = trajectories_path.read_text(encoding="utf-8").splitlines()
    trajectories = [json.loads(line) for line in lines if line.strip()]
    results, runner, extra = asyncio.run(evaluate(trajectories, bench_calls))
    markdown, report, ok = scorecard(results, runner, extra)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "scorecard.md").write_text(markdown, encoding="utf-8")
    (out_dir / "scorecard.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(markdown)
    return ok


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--trajectories", type=Path, default=ROOT / "trajectories.jsonl")
    parser.add_argument("--out", type=Path, default=ROOT / "results")
    parser.add_argument("--bench-calls", type=int, default=300)
    cli = parser.parse_args()
    sys.exit(0 if main(cli.trajectories, cli.out, cli.bench_calls) else 1)
