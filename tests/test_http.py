"""End-to-end tests over real HTTP: agent -> gateway -> mock CRM."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pydantic import ValidationError

from examples.crm_mcp_server.stack import (
    DEMO_KEYS,
    DEMO_POLICY,
    Stack,
    agent_client,
    auth,
    running_stack,
)
from mcp_policy_gateway.config import Settings
from mcp_policy_gateway.gateway import META_KEY
from mcp_policy_gateway.server import create_app

pytestmark = pytest.mark.anyio

AGENT_KEY = DEMO_KEYS["acme-support-bot"]
APPROVER_KEY = DEMO_KEYS["acme-approver"]
ADMIN_KEY = DEMO_KEYS["acme-admin"]


@pytest.fixture
async def stack() -> AsyncIterator[Stack]:
    async with running_stack() as running:
        yield running


@pytest.fixture
async def http(stack: Stack) -> AsyncIterator[httpx2.AsyncClient]:
    async with httpx2.AsyncClient(base_url=stack.gateway_url, timeout=30) as client:
        yield client


async def test_health(http: httpx2.AsyncClient) -> None:
    assert (await http.get("/healthz")).json() == {"status": "ok"}


async def test_mcp_requires_a_valid_api_key(http: httpx2.AsyncClient) -> None:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    missing = await http.post("/mcp", json=body, headers={"X-Session-Id": "s1"})
    wrong = await http.post("/mcp", json=body, headers={**auth("nope"), "X-Session-Id": "s1"})
    assert (missing.status_code, wrong.status_code) == (401, 401)
    assert missing.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("session", ["", "has space", "x" * 129, "a:b"])
async def test_mcp_requires_a_well_formed_session_id(
    http: httpx2.AsyncClient, session: str
) -> None:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    response = await http.post(
        "/mcp", json=body, headers={**auth(AGENT_KEY), "X-Session-Id": session}
    )
    assert response.status_code == 400


async def test_browser_origins_are_refused(http: httpx2.AsyncClient) -> None:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    headers = {**auth(AGENT_KEY), "X-Session-Id": "s1", "Origin": "https://evil.example.com"}
    response = await http.post("/mcp", json=body, headers=headers)
    assert response.status_code == 403


async def test_agent_end_to_end_over_mcp(stack: Stack) -> None:
    async with agent_client(stack, AGENT_KEY, "run-1") as agent:
        names = {t.name for t in (await agent.list_tools()).tools}
        assert "crm_get_customer" in names
        assert "crm_delete_customer" not in names
        result = await agent.call_tool("crm_get_customer", {"customer_id": "acme-C001"})
        assert result.meta is not None
        assert result.meta[META_KEY]["status"] == "REDACTED"
        assert "jane.doe@example.com" not in result.model_dump_json()
        blocked = await agent.call_tool("crm_get_customer", {"customer_id": "globex-C001"})
        assert blocked.is_error
        assert blocked.structured_content["reason"] == "argument_violation"


async def test_approval_flow_over_rest(stack: Stack, http: httpx2.AsyncClient) -> None:
    async with agent_client(stack, AGENT_KEY, "run-2") as agent:
        pending = await agent.call_tool(
            "crm_update_ticket", {"ticket_id": "acme-T1002", "status": "closed", "note": "fixed"}
        )
        approval_id = pending.structured_content["approval_id"]

        queue = (await http.get("/approvals", headers=auth(APPROVER_KEY))).json()
        assert [item["approval_id"] for item in queue] == [approval_id]
        detail = (await http.get(f"/approvals/{approval_id}", headers=auth(APPROVER_KEY))).json()
        assert detail["diff"]["status"] == {"from": "pending", "to": "closed"}

        assert (await http.get("/approvals", headers=auth(AGENT_KEY))).status_code == 403
        approved = await http.post(f"/approvals/{approval_id}/approve", headers=auth(APPROVER_KEY))
        assert approved.status_code == 200
        assert approved.json()["status"] == "executed"
        replay = await http.post(f"/approvals/{approval_id}/approve", headers=auth(APPROVER_KEY))
        assert (replay.status_code, replay.json()["error"]) == (409, "approval_already_decided")

        polled = await agent.call_tool("gateway_approval_status", {"approval_id": approval_id})
        assert polled.structured_content["status"] == "executed"


async def test_approval_routes_validate_ids(http: httpx2.AsyncClient) -> None:
    response = await http.post("/approvals/not-an-id/approve", headers=auth(APPROVER_KEY))
    assert response.status_code == 422
    missing = await http.post(f"/approvals/{'0' * 32}/approve", headers=auth(APPROVER_KEY))
    assert missing.status_code == 404
    rejected = await http.post(f"/approvals/{'0' * 32}/reject", headers=auth(APPROVER_KEY))
    assert rejected.status_code == 404
    unauthenticated = await http.post(f"/approvals/{'0' * 32}/approve")
    assert unauthenticated.status_code == 401


async def test_kill_switch_endpoint(stack: Stack, http: httpx2.AsyncClient) -> None:
    async with agent_client(stack, AGENT_KEY, "run-3") as agent:
        ok = await agent.call_tool("crm_get_ticket", {"ticket_id": "acme-T1001"})
        assert not ok.is_error
        forbidden = await http.post("/admin/kill-switch/run-3", headers=auth(APPROVER_KEY))
        assert forbidden.status_code == 403
        killed = await http.post("/admin/kill-switch/run-3", headers=auth(ADMIN_KEY))
        assert killed.json() == {"session_id": "run-3", "killed": True}
        after = await agent.call_tool("crm_get_ticket", {"ticket_id": "acme-T1001"})
        assert after.structured_content["reason"] == "kill_switch"


async def test_audit_verify_endpoint(stack: Stack, http: httpx2.AsyncClient) -> None:
    async with agent_client(stack, AGENT_KEY, "run-4") as agent:
        await agent.call_tool("crm_get_ticket", {"ticket_id": "acme-T1001"})
    report = (await http.get("/admin/audit/verify", headers=auth(ADMIN_KEY))).json()
    assert report["ok"] is True
    assert report["records"] >= 1
    assert (await http.get("/admin/audit/verify", headers=auth(AGENT_KEY))).status_code == 403


async def test_unauthenticated_client_cannot_connect(stack: Stack) -> None:
    async with httpx2.AsyncClient(headers={"X-Session-Id": "s1"}) as http:
        with pytest.raises(Exception):  # noqa: B017, PT011 - transport-level failure type varies
            async with Client(streamable_http_client(stack.mcp_url, http_client=http)) as client:
                await client.list_tools()


def test_settings_require_an_explicit_state_backend() -> None:
    with pytest.raises(ValidationError, match="redis_url"):
        Settings(
            policy_path=DEMO_POLICY, upstreams={"crm": "http://127.0.0.1:9/mcp"}, _env_file=None
        )  # type: ignore[call-arg]


async def test_gateway_refuses_to_start_with_published_demo_keys(tmp_path: Path) -> None:
    settings = Settings(
        policy_path=DEMO_POLICY,
        upstreams={"crm": "http://127.0.0.1:9/mcp"},  # never contacted: the check runs first
        redis_url="memory://",
        database_url=f"sqlite+aiosqlite:///{tmp_path / 'gw.db'}",
        _env_file=None,  # type: ignore[call-arg]
    )
    app = create_app(settings)
    with pytest.raises(RuntimeError, match="demo API keys"):
        async with app.router.lifespan_context(app):
            pass
