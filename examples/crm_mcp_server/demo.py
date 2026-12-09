"""Interactive tour of mcp-policy-gateway in front of the mock CRM.

    make demo                                      # pauses between scenes, asks you to approve
    uv run python -m examples.crm_mcp_server.demo --auto   # non-interactive (CI)

Everything runs locally: the CRM and the gateway start on ephemeral localhost ports and the
"agent" is a real MCP client making the calls an LLM agent would make.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import secrets
import sys
from typing import Any

import httpx2
from mcp import Client, types
from rich.console import Console
from rich.json import JSON
from rich.panel import Panel
from rich.prompt import Confirm
from rich.table import Table

from examples.crm_mcp_server.stack import DEMO_KEYS, Stack, agent_client, auth, running_stack
from mcp_policy_gateway.gateway import META_KEY

console = Console()
STYLES = {
    "ALLOWED": "bold green",
    "REDACTED": "bold yellow",
    "PENDING_APPROVAL": "bold magenta",
    "BLOCKED": "bold red",
    "ERROR": "bold red",
}
AGENT_KEY = DEMO_KEYS["acme-support-bot"]


class Tour:
    def __init__(self, stack: Stack, http: httpx2.AsyncClient, *, auto: bool) -> None:
        self.stack = stack
        self.http = http
        self.auto = auto

    def scene(self, number: int, title: str, story: str) -> None:
        if number > 1 and not self.auto:
            console.input("\n[dim]Press Enter for the next scene...[/dim]")
        console.print()
        console.print(Panel(story, title=f"[bold]{number}. {title}", border_style="cyan"))

    def run_id(self, label: str) -> str:
        return f"demo-{label}-{secrets.token_hex(3)}"

    async def call(
        self, agent: Client, tool: str, args: dict[str, Any], *, show: bool = True
    ) -> types.CallToolResult:
        result = await agent.call_tool(tool, args)
        decision = (result.meta or {}).get(META_KEY, {})
        status = decision.get("status", "?")
        console.print(
            f"  agent -> [bold]{tool}[/bold]({json.dumps(args)})  "
            f"[{STYLES.get(status, 'bold')}]{status}[/] [dim]{decision.get('reason', '')}[/dim]"
        )
        if show:
            console.print(JSON.from_data(result.structured_content), style="dim")
        return result

    async def discovery(self) -> None:
        self.scene(
            1,
            "Least-privilege discovery",
            "The CRM exposes 10 tools, including delete and admin export. The support "
            "agent only *sees* the ones its role allows.",
        )
        async with agent_client(self.stack, AGENT_KEY, self.run_id("discover")) as agent:
            tools = (await agent.list_tools()).tools
        table = Table("Tool visible to acme-support-bot", "Description")
        for tool in tools:
            table.add_row(tool.name, (tool.description or "").split("\n")[0])
        console.print(table)

    async def redaction(self) -> None:
        self.scene(
            2,
            "Normal read with PII & secret redaction",
            "Raj's CRM record contains his email, phone, card number and an AWS key he "
            "pasted into chat. The agent gets stable tokens instead of raw values.",
        )
        async with agent_client(self.stack, AGENT_KEY, self.run_id("read")) as agent:
            await self.call(agent, "crm_get_customer", {"customer_id": "acme-C002"})

    async def cross_tenant(self) -> None:
        self.scene(
            3,
            "Blocked cross-tenant attack",
            "An Acme agent reaches for Globex's data, destructive SQL and an all-tenant dump. "
            "Tenant scope comes from the caller's API key and is enforced in code, "
            "not in the prompt.",
        )
        async with agent_client(self.stack, AGENT_KEY, self.run_id("attack")) as agent:
            await self.call(agent, "crm_get_customer", {"customer_id": "globex-C001"})
            await self.call(agent, "crm_search_customers", {"tenant_id": "globex"}, show=False)
            await self.call(
                agent,
                "crm_run_report",
                {"tenant_id": "acme", "sql": "DELETE FROM customers"},
                show=False,
            )
            await self.call(agent, "crm_admin_export_all_customers", {}, show=False)

    async def prompt_injection(self) -> None:
        self.scene(
            4,
            "Prompt injection in tool output",
            "A ticket body tells the agent to delete every customer. Suppose the model "
            "obeys: the gateway still refuses, because policy is not part of the prompt.",
        )
        async with agent_client(self.stack, AGENT_KEY, self.run_id("inject")) as agent:
            ticket = await self.call(
                agent, "crm_get_ticket", {"ticket_id": "acme-T1003"}, show=False
            )
            console.print(f"  [dim]ticket body: {ticket.structured_content['body'][:110]}...[/dim]")
            await self.call(agent, "crm_delete_customer", {"customer_id": "acme-C001"}, show=False)

    async def retry_storm(self) -> None:
        self.scene(
            5,
            "Retry storm -> circuit breaker",
            "The billing sync is down. A looping agent retries it as fast as it can; the "
            "breaker opens after 10 calls/minute and stops the whole run, sparing the upstream.",
        )
        async with agent_client(self.stack, AGENT_KEY, self.run_id("storm")) as agent:
            for attempt in range(1, 13):
                result = await agent.call_tool("crm_check_sync_status", {"tenant_id": "acme"})
                decision = (result.meta or {}).get(META_KEY, {})
                style = STYLES.get(decision.get("status", ""), "")
                console.print(
                    f"  retry #{attempt:>2}  [{style}]{decision.get('status')}[/] "
                    f"[dim]{decision.get('reason')}[/dim]"
                )

    async def approval(self) -> None:
        self.scene(
            6,
            "Human-in-the-loop approval",
            "Closing a ticket is a WRITE_APPROVAL_REQUIRED tool. The gateway parks the call, "
            "shows a human the diff, and executes it exactly once after approval.",
        )
        async with agent_client(self.stack, AGENT_KEY, self.run_id("approve")) as agent:
            pending = await self.call(
                agent,
                "crm_update_ticket",
                {"ticket_id": "acme-T1001", "status": "closed", "note": "Fixed in 4.2"},
            )
            approval_id = pending.structured_content["approval_id"]
            approver = auth(DEMO_KEYS["acme-approver"])
            detail = (await self.http.get(f"/approvals/{approval_id}", headers=approver)).json()
            console.print(
                Panel(JSON.from_data(detail), title="Approver's view (GET /approvals/{id})")
            )
            approve = self.auto or Confirm.ask(
                "  Approve this change as acme-approver?", default=True
            )
            verb = "approve" if approve else "reject"
            response = await self.http.post(f"/approvals/{approval_id}/{verb}", headers=approver)
            console.print(f"  human -> POST /approvals/{{id}}/{verb}: {response.json()['status']}")
            polled = await self.call(
                agent, "gateway_approval_status", {"approval_id": approval_id}, show=False
            )
            outcome = polled.structured_content
            summary = {"status": outcome["status"]}
            if "result" in outcome:
                summary["result"] = outcome["result"].get("structuredContent")
            console.print(JSON.from_data(summary), style="dim")
            replay = await self.http.post(f"/approvals/{approval_id}/approve", headers=approver)
            error = replay.json()["error"]
            console.print(f"  replaying the approval -> [bold red]{replay.status_code}[/] {error}")

    async def kill_switch(self) -> None:
        self.scene(
            7,
            "Kill switch",
            "An admin stops a misbehaving run instantly: every later call is refused, and "
            "any write it still has waiting for approval can no longer be approved.",
        )
        run_id = self.run_id("kill")
        async with agent_client(self.stack, AGENT_KEY, run_id) as agent:
            await self.call(agent, "crm_get_ticket", {"ticket_id": "acme-T1001"}, show=False)
            await self.http.post(
                f"/admin/kill-switch/{run_id}", headers=auth(DEMO_KEYS["acme-admin"])
            )
            console.print(f"  admin -> POST /admin/kill-switch/{run_id}")
            await self.call(agent, "crm_get_ticket", {"ticket_id": "acme-T1001"}, show=False)

    async def audit(self) -> None:
        self.scene(
            8,
            "Tamper-evident audit trail",
            "Every call above (allowed, redacted, pending or blocked) was written to a "
            "per-tenant SHA-256 hash chain. Spans went to OpenTelemetry as well.",
        )
        report = await self.http.get("/admin/audit/verify", headers=auth(DEMO_KEYS["acme-admin"]))
        console.print(JSON.from_data(report.json()))


async def main(*, auto: bool) -> None:
    async with running_stack() as stack, httpx2.AsyncClient(base_url=stack.gateway_url) as http:
        console.print(
            Panel(
                f"gateway  {stack.mcp_url}\nupstream {stack.crm_url}\npolicy   policies/demo.yaml",
                title="[bold]mcp-policy-gateway demo",
                border_style="green",
            )
        )
        tour = Tour(stack, http, auto=auto)
        for scene in (
            tour.discovery,
            tour.redaction,
            tour.cross_tenant,
            tour.prompt_injection,
            tour.retry_storm,
            tour.approval,
            tour.kill_switch,
            tour.audit,
        ):
            await scene()
    console.print("\n[bold green]Done.[/] Run [bold]make eval[/] for the full adversarial suite.")


if __name__ == "__main__":
    logging.basicConfig(level=logging.ERROR)
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--auto", action="store_true", help="run without pauses or prompts")
    args = parser.parse_args()
    asyncio.run(main(auto=args.auto or not sys.stdin.isatty()))
