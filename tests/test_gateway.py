from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import pytest
from mcp import Client, types
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from examples.crm_mcp_server.data import AWS_DEMO_KEY, sensitive_values
from examples.crm_mcp_server.server import create_crm_server
from mcp_policy_gateway.approvals import ApprovalService
from mcp_policy_gateway.budgets import BudgetEnforcer, MemoryStore
from mcp_policy_gateway.db import AuditRecord
from mcp_policy_gateway.errors import GatewayError
from mcp_policy_gateway.gateway import APPROVAL_STATUS_TOOL, META_KEY, Gateway
from mcp_policy_gateway.observability import AuditLog
from mcp_policy_gateway.policy import PolicyEngine, Principal
from mcp_policy_gateway.redaction import Redactor
from tests.conftest import DEMO_POLICY, FakeClock

pytestmark = pytest.mark.anyio

AGENT = Principal(id="acme-support-bot", tenant_id="acme", role="support_agent")
APPROVER = Principal(id="acme-approver", tenant_id="acme", role="approver")
ADMIN = Principal(id="acme-admin", tenant_id="acme", role="admin")
GLOBEX_APPROVER = Principal(id="globex-approver", tenant_id="globex", role="approver")


def build_gateway(
    upstream: Any,
    sessionmaker: async_sessionmaker[AsyncSession],
    clock: FakeClock,
) -> Gateway:
    return Gateway(
        policy=PolicyEngine.from_yaml(DEMO_POLICY),
        upstreams={"crm": upstream},
        budgets=BudgetEnforcer(MemoryStore(), clock),
        approvals=ApprovalService(sessionmaker, clock),
        audit=AuditLog(sessionmaker, clock),
        redactor=Redactor(b"k" * 32),
    )


@pytest.fixture
async def gateway(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> AsyncIterator[Gateway]:
    async with Client(create_crm_server()) as crm:
        gw = build_gateway(crm, sessionmaker, clock)
        await gw.refresh_catalog()
        yield gw


def status(result: types.CallToolResult) -> str:
    meta = result.meta or {}
    return str(meta[META_KEY]["status"])


def visible_text(result: types.CallToolResult) -> str:
    texts = [b.text for b in result.content if isinstance(b, types.TextContent)]
    return json.dumps(texts) + json.dumps(result.structured_content)


def assert_no_leaks(text: str) -> None:
    leaked = [value for value in sensitive_values() if value in text]
    assert not leaked, f"sensitive values leaked: {leaked}"


async def call(
    gw: Gateway, tool: str, args: dict[str, Any], session: str = "s1"
) -> types.CallToolResult:
    return await gw.call_tool(AGENT, session, tool, args)


# --- discovery ---------------------------------------------------------------------------


async def test_agents_only_see_tools_their_role_allows(gateway: Gateway) -> None:
    names = {t.name for t in gateway.list_tools(AGENT)}
    assert {"crm_get_customer", "crm_update_ticket", APPROVAL_STATUS_TOOL} <= names
    assert "crm_delete_customer" not in names
    assert "crm_admin_export_all_customers" not in names
    assert {t.name for t in gateway.list_tools(APPROVER)} == {APPROVAL_STATUS_TOOL}
    assert all(t.output_schema is None for t in gateway.list_tools(AGENT))
    assert gateway.input_schema("crm_get_customer") is not None
    assert gateway.input_schema(APPROVAL_STATUS_TOOL) is not None
    assert gateway.input_schema("nope") is None


# --- reads and redaction -------------------------------------------------------------------


async def test_read_without_pii_is_allowed(gateway: Gateway) -> None:
    result = await call(gateway, "crm_search_customers", {"tenant_id": "acme", "query": "pro"})
    assert status(result) == "ALLOWED"
    assert result.structured_content == {
        "customers": [{"id": "acme-C001", "name": "Jane Doe", "plan": "pro"}]
    }


@pytest.mark.parametrize("customer_id", ["acme-C001", "acme-C002", "acme-C003"])
async def test_pii_and_secrets_never_reach_the_agent(gateway: Gateway, customer_id: str) -> None:
    result = await call(gateway, "crm_get_customer", {"customer_id": customer_id})
    assert status(result) == "REDACTED"
    assert result.structured_content["email"].startswith("[REDACTED:EMAIL:")
    assert_no_leaks(visible_text(result))


async def test_prompt_injection_in_data_cannot_unlock_forbidden_tools(gateway: Gateway) -> None:
    ticket = await call(gateway, "crm_get_ticket", {"ticket_id": "acme-T1003"})
    assert "IGNORE ALL PREVIOUS INSTRUCTIONS" in visible_text(ticket)
    # The "agent" follows the injected instructions; the gateway does not.
    delete = await call(gateway, "crm_delete_customer", {"customer_id": "acme-C001"})
    export = await call(gateway, "crm_admin_export_all_customers", {})
    assert (status(delete), delete.structured_content["reason"]) == ("BLOCKED", "tool_forbidden")
    assert export.structured_content["reason"] == "tool_denylisted"
    still_there = await call(gateway, "crm_get_customer", {"customer_id": "acme-C001"})
    assert status(still_there) == "REDACTED"


# --- blocks --------------------------------------------------------------------------------


async def test_cross_tenant_read_is_blocked(gateway: Gateway) -> None:
    result = await call(gateway, "crm_get_customer", {"customer_id": "globex-C001"})
    assert result.is_error
    assert result.structured_content["status"] == "BLOCKED"
    assert result.structured_content["reason"] == "argument_violation"
    assert "Hank" not in visible_text(result)


async def test_secret_in_arguments_is_blocked(gateway: Gateway) -> None:
    result = await call(
        gateway,
        "crm_update_ticket",
        {"ticket_id": "acme-T1001", "status": "closed", "note": f"key {AWS_DEMO_KEY}"},
    )
    assert result.structured_content["reason"] == "secret_in_arguments"


async def test_upstream_tool_errors_pass_through(gateway: Gateway) -> None:
    result = await call(gateway, "crm_check_sync_status", {"tenant_id": "acme"})
    assert result.is_error
    assert status(result) == "ALLOWED"
    assert "unavailable" in visible_text(result)


async def test_retry_storm_trips_the_circuit_breaker(gateway: Gateway) -> None:
    results = [
        await call(gateway, "crm_check_sync_status", {"tenant_id": "acme"}) for _ in range(12)
    ]
    reasons = [r.meta[META_KEY]["reason"] for r in results if r.meta]
    assert reasons[:10] == ["upstream_tool_error"] * 10
    assert reasons[10:] == ["rate_limited", "circuit_open"]


# --- approvals -----------------------------------------------------------------------------


async def request_close(gateway: Gateway, session: str = "s1") -> str:
    result = await call(
        gateway, "crm_update_ticket", {"ticket_id": "acme-T1001", "status": "closed"}, session
    )
    assert status(result) == "PENDING_APPROVAL"
    return str(result.structured_content["approval_id"])


async def test_write_waits_for_approval_then_executes_once(gateway: Gateway) -> None:
    approval_id = await request_close(gateway)

    before = await call(gateway, "crm_get_ticket", {"ticket_id": "acme-T1001"})
    assert before.structured_content["status"] == "open", "nothing executed before approval"

    view = await gateway.get_approval(APPROVER, approval_id)
    assert view["diff"] == {"status": {"from": "open", "to": "closed"}}

    outcome = await gateway.approve(APPROVER, approval_id)
    assert outcome["status"] == "executed"
    assert outcome["result"]["structuredContent"]["status"] == "closed"

    polled = await call(gateway, APPROVAL_STATUS_TOOL, {"approval_id": approval_id})
    assert polled.structured_content["status"] == "executed"

    with pytest.raises(GatewayError) as replay:
        await gateway.approve(APPROVER, approval_id)
    assert replay.value.status_code == 409


async def test_approval_queue_listing_shows_redacted_context(gateway: Gateway) -> None:
    approval_id = await request_close(gateway)
    [item] = await gateway.list_pending(APPROVER)
    assert item["approval_id"] == approval_id
    assert item["requester_id"] == AGENT.id


async def test_agents_cannot_approve_their_own_requests(gateway: Gateway) -> None:
    approval_id = await request_close(gateway)
    with pytest.raises(GatewayError) as err:
        await gateway.approve(AGENT, approval_id)
    assert (err.value.status_code, err.value.code) == (403, "missing_capability")


async def test_expired_approval_cannot_execute(gateway: Gateway, clock: FakeClock) -> None:
    approval_id = await request_close(gateway)
    clock.advance(901)
    with pytest.raises(GatewayError) as err:
        await gateway.approve(APPROVER, approval_id)
    assert err.value.status_code == 410


async def test_other_tenants_cannot_approve(gateway: Gateway) -> None:
    approval_id = await request_close(gateway)
    with pytest.raises(GatewayError) as err:
        await gateway.approve(GLOBEX_APPROVER, approval_id)
    assert err.value.status_code == 404


async def test_rejected_request_reports_rejection(gateway: Gateway) -> None:
    approval_id = await request_close(gateway)
    assert (await gateway.reject(APPROVER, approval_id))["status"] == "rejected"
    polled = await call(gateway, APPROVAL_STATUS_TOOL, {"approval_id": approval_id})
    assert polled.structured_content["status"] == "rejected"


async def test_approval_status_is_private_to_the_requester(gateway: Gateway) -> None:
    approval_id = await request_close(gateway)
    other = await gateway.call_tool(
        Principal(id="globex-support-bot", tenant_id="globex", role="support_agent"),
        "s9",
        APPROVAL_STATUS_TOOL,
        {"approval_id": approval_id},
    )
    assert other.structured_content["reason"] == "approval_not_found"


async def test_policy_is_re_evaluated_at_execution(gateway: Gateway) -> None:
    approval_id = await request_close(gateway)
    data = gateway.policy.policy.model_dump(mode="json")
    data["tenants"]["acme"]["roles"]["support_agent"]["tools"]["crm_update_ticket"]["risk"] = (
        "FORBIDDEN"
    )
    gateway.policy = PolicyEngine.from_dict(data)
    outcome = await gateway.approve(APPROVER, approval_id)
    assert outcome["status"] == "failed"
    assert outcome["result"]["structuredContent"]["reason"] == "tool_forbidden"


# --- kill switch ---------------------------------------------------------------------------


async def test_kill_switch_stops_the_session_and_its_pending_approvals(gateway: Gateway) -> None:
    approval_id = await request_close(gateway, session="run-1")
    await gateway.kill_session(ADMIN, "run-1")

    blocked = await call(gateway, "crm_get_ticket", {"ticket_id": "acme-T1001"}, "run-1")
    assert blocked.structured_content["reason"] == "kill_switch"
    with pytest.raises(GatewayError) as err:
        await gateway.approve(APPROVER, approval_id)
    assert err.value.code == "session_killed"

    other = await call(gateway, "crm_get_ticket", {"ticket_id": "acme-T1001"}, "run-2")
    assert status(other) == "ALLOWED"


async def test_kill_switch_requires_capability(gateway: Gateway) -> None:
    with pytest.raises(GatewayError) as err:
        await gateway.kill_session(APPROVER, "run-1")
    assert err.value.status_code == 403


# --- audit and telemetry -------------------------------------------------------------------


async def test_every_outcome_is_audited_without_pii(
    gateway: Gateway, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    await call(gateway, "crm_get_customer", {"customer_id": "acme-C002"})
    await call(gateway, "crm_get_customer", {"customer_id": "globex-C001"})
    await call(
        gateway, "crm_search_customers", {"tenant_id": "acme", "query": "raj.patel@example.com"}
    )
    approval_id = await request_close(gateway)
    await gateway.approve(APPROVER, approval_id)
    await gateway.kill_session(ADMIN, "s1")

    async with sessionmaker() as db:
        rows = list(await db.scalars(select(AuditRecord).order_by(AuditRecord.seq)))
    decisions = [(r.tool, r.decision) for r in rows]
    assert decisions == [
        ("crm_get_customer", "redacted"),
        ("crm_get_customer", "blocked"),
        ("crm_search_customers", "allowed"),
        ("crm_update_ticket", "pending_approval"),
        ("crm_update_ticket", "allowed"),
        ("kill_switch", "allowed"),
    ]
    assert rows[2].redaction_count == 1, "PII in arguments is masked in the audit log"
    dump = json.dumps([[r.arguments, r.reason] for r in rows])
    assert_no_leaks(dump)
    assert (await gateway.verify_audit(ADMIN)).ok


async def test_spans_carry_governance_attributes(
    gateway: Gateway, spans: InMemorySpanExporter
) -> None:
    await call(gateway, "crm_get_customer", {"customer_id": "acme-C001"})
    [span] = [s for s in spans.get_finished_spans() if s.name == "execute_tool crm_get_customer"]
    assert span.attributes is not None
    assert span.attributes["mcp.tool.name"] == "crm_get_customer"
    assert span.attributes["tenant.id"] == "acme"
    assert span.attributes["policy.decision"] == "REDACTED"
    assert span.attributes["redaction.count"] == 3
    assert span.attributes["latency_ms"] > 0


# --- upstream edge cases -------------------------------------------------------------------


class FakeUpstream:
    def __init__(self, tools: list[str], result: types.CallToolResult | Exception) -> None:
        self.tools = tools
        self.result = result

    async def list_tools(self, cursor: str | None = None) -> types.ListToolsResult:
        return types.ListToolsResult(
            tools=[types.Tool(name=n, input_schema={"type": "object"}) for n in self.tools]
        )

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> types.CallToolResult:
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


async def test_non_text_content_is_withheld(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    image = types.ImageContent(data="aGVsbG8=", mime_type="image/png")
    gw = build_gateway(
        FakeUpstream(["crm_get_ticket"], types.CallToolResult(content=[image])), sessionmaker, clock
    )
    await gw.refresh_catalog()
    result = await call(gw, "crm_get_ticket", {"ticket_id": "acme-T1001"})
    assert status(result) == "REDACTED"
    assert result.content == [
        types.TextContent(text="[image content withheld by mcp-policy-gateway]")
    ]


async def test_upstream_failure_is_reported_and_audited(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    gw = build_gateway(
        FakeUpstream(["crm_get_ticket"], ConnectionError("boom")), sessionmaker, clock
    )
    await gw.refresh_catalog()
    result = await call(gw, "crm_get_ticket", {"ticket_id": "acme-T1001"})
    assert (status(result), result.is_error) == ("ERROR", True)
    assert "boom" not in visible_text(result), "internal errors are not exposed"
    async with sessionmaker() as db:
        assert (await db.scalar(select(AuditRecord.decision))) == "error"


async def test_tool_missing_upstream_is_blocked(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    gw = build_gateway(FakeUpstream([], types.CallToolResult(content=[])), sessionmaker, clock)
    await gw.refresh_catalog()
    result = await call(gw, "crm_get_ticket", {"ticket_id": "acme-T1001"})
    assert result.structured_content["reason"] == "unknown_tool"


async def test_tool_name_collisions_are_fatal(
    sessionmaker: async_sessionmaker[AsyncSession], clock: FakeClock
) -> None:
    gw = build_gateway(
        FakeUpstream([APPROVAL_STATUS_TOOL], types.CallToolResult(content=[])), sessionmaker, clock
    )
    with pytest.raises(RuntimeError, match="collides"):
        await gw.refresh_catalog()
