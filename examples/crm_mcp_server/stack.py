"""Run the mock CRM and the gateway in one process on ephemeral localhost ports.

Used by the HTTP tests, the CLI demo and the eval harness so that every one of them
exercises the real network path: agent -> HTTP/MCP -> gateway -> HTTP/MCP -> CRM.
"""

from __future__ import annotations

import asyncio
import secrets
import tempfile
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx2
import uvicorn
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from examples.crm_mcp_server.server import create_app as create_crm_app
from mcp_policy_gateway.config import Settings
from mcp_policy_gateway.server import create_app as create_gateway_app

DEMO_POLICY = Path(__file__).resolve().parents[2] / "policies" / "demo.yaml"

# Plaintext of the demo keys hashed in policies/demo.yaml. Demo use only.
DEMO_KEYS = {
    "acme-support-bot": "demo-acme-agent-key",
    "acme-approver": "demo-acme-approver-key",
    "acme-admin": "demo-acme-admin-key",
    "globex-support-bot": "demo-globex-agent-key",
    "globex-approver": "demo-globex-approver-key",
    "globex-admin": "demo-globex-admin-key",
}


@dataclass(frozen=True)
class Stack:
    gateway_url: str
    crm_url: str

    @property
    def mcp_url(self) -> str:
        return f"{self.gateway_url}/mcp"


async def _serve(app: Any) -> tuple[uvicorn.Server, asyncio.Task[None], int]:  # noqa: ANN401
    server = uvicorn.Server(
        uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning", lifespan="on")
    )
    task = asyncio.create_task(server.serve())
    while not server.started:
        if task.done():
            task.result()  # surface startup errors
            raise RuntimeError("server exited during startup")
        await asyncio.sleep(0.01)
    port: int = server.servers[0].sockets[0].getsockname()[1]
    return server, task, port


@asynccontextmanager
async def running_stack(
    *,
    policy_path: Path = DEMO_POLICY,
    clock: Callable[[], float] = time.time,
    database_url: str | None = None,
) -> AsyncIterator[Stack]:
    servers: list[tuple[uvicorn.Server, asyncio.Task[None]]] = []
    with tempfile.TemporaryDirectory() as tmp:
        try:
            crm, crm_task, crm_port = await _serve(create_crm_app())
            servers.append((crm, crm_task))
            crm_url = f"http://127.0.0.1:{crm_port}/mcp"
            settings = Settings(
                policy_path=policy_path,
                upstreams={"crm": crm_url},
                database_url=database_url or f"sqlite+aiosqlite:///{Path(tmp) / 'gateway.db'}",
                redaction_key=secrets.token_urlsafe(32),
                redis_url="memory://",
                allow_demo_keys=True,
                _env_file=None,  # type: ignore[call-arg]
            )
            gateway, gw_task, gw_port = await _serve(create_gateway_app(settings, clock=clock))
            servers.append((gateway, gw_task))
            yield Stack(gateway_url=f"http://127.0.0.1:{gw_port}", crm_url=crm_url)
        finally:
            for server, task in reversed(servers):
                server.should_exit = True
                await task


@asynccontextmanager
async def agent_client(stack: Stack, api_key: str, session_id: str) -> AsyncIterator[Client]:
    """An MCP client that talks to the gateway as one agent run."""
    headers = {"Authorization": f"Bearer {api_key}", "X-Session-Id": session_id}
    async with (
        httpx2.AsyncClient(headers=headers, timeout=30) as http,
        Client(streamable_http_client(stack.mcp_url, http_client=http), cache=None) as client,
    ):
        yield client


def auth(api_key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}
