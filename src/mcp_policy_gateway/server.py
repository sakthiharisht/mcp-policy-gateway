"""HTTP surface: the MCP endpoint for agents plus REST endpoints for humans and admins.

POST /mcp                               agents (MCP Streamable HTTP; Bearer + X-Session-Id)
GET  /approvals                         approvers: pending queue for their tenant
GET  /approvals/{id}                    approvers: full context and diff preview
POST /approvals/{id}/approve|reject     approvers
POST /admin/kill-switch/{session_id}    admins: stop a session immediately
GET  /admin/audit/verify                admins: verify their tenant's hash chain
GET  /healthz
"""

from __future__ import annotations

import logging
import re
import secrets
import time
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import asdict
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Path, Request
from fastapi.responses import JSONResponse
from mcp import Client, types
from mcp.server import Server
from mcp.server.context import ServerRequestContext
from mcp.server.streamable_http_manager import StreamableHTTPASGIApp, StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import async_sessionmaker
from starlette.datastructures import Headers
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from mcp_policy_gateway import __version__
from mcp_policy_gateway.approvals import ApprovalService
from mcp_policy_gateway.budgets import BudgetEnforcer, CounterStore, MemoryStore, RedisStore
from mcp_policy_gateway.config import Settings
from mcp_policy_gateway.db import create_engine, init_db
from mcp_policy_gateway.errors import GatewayError
from mcp_policy_gateway.gateway import Gateway
from mcp_policy_gateway.observability import AuditLog
from mcp_policy_gateway.policy import PolicyEngine, Principal
from mcp_policy_gateway.redaction import Redactor

logger = logging.getLogger(__name__)

MEMORY_STATE_URL = "memory://"
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
APPROVAL_ID = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]
SESSION_ID = Annotated[str, Path(pattern=SESSION_ID_RE.pattern)]


class _Runtime:
    """Holds the gateway once the lifespan has connected to its dependencies."""

    gateway: Gateway | None = None

    def get(self) -> Gateway:
        if self.gateway is None:
            raise RuntimeError("gateway is not started")
        return self.gateway


def _bearer(headers: Headers) -> str:
    scheme, _, token = headers.get("authorization", "").partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


class _McpAuth:
    """Reject unauthenticated MCP traffic before the protocol layer sees it."""

    def __init__(self, app: ASGIApp, runtime: _Runtime) -> None:
        self._app = app
        self._runtime = runtime

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        headers = Headers(scope=scope)
        principal = self._runtime.get().policy.authenticate(_bearer(headers))
        if principal is None:
            response = JSONResponse(
                {"error": "unauthorized", "message": "missing or invalid API key"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            return await response(scope, receive, send)
        session_id = headers.get("x-session-id", "")
        if not SESSION_ID_RE.fullmatch(session_id):
            response = JSONResponse(
                {
                    "error": "invalid_session",
                    "message": "X-Session-Id must match [A-Za-z0-9._-]{1,128}",
                },
                status_code=400,
            )
            return await response(scope, receive, send)
        scope["state"] = {
            **scope.get("state", {}),
            "principal": principal,
            "session_id": session_id,
        }
        return await self._app(scope, receive, send)


def _mcp_caller(ctx: ServerRequestContext[Any, Any]) -> tuple[Principal, str]:
    state = getattr(ctx.request, "state", None)
    principal = getattr(state, "principal", None)
    session_id = getattr(state, "session_id", None)
    if not isinstance(principal, Principal) or not isinstance(session_id, str):
        raise PermissionError("unauthenticated MCP request")  # fail closed
    return principal, session_id


def _mcp_server(runtime: _Runtime) -> Server[Any]:
    async def on_list_tools(
        ctx: ServerRequestContext[Any, Any], _params: types.PaginatedRequestParams | None
    ) -> types.ListToolsResult:
        principal, _ = _mcp_caller(ctx)
        return types.ListToolsResult(tools=runtime.get().list_tools(principal))

    async def on_call_tool(
        ctx: ServerRequestContext[Any, Any], params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        principal, session_id = _mcp_caller(ctx)
        return await runtime.get().call_tool(
            principal, session_id, params.name, dict(params.arguments or {})
        )

    return Server(
        "mcp-policy-gateway",
        version=__version__,
        instructions="Governed access to enterprise tools. Blocked calls explain why.",
        on_list_tools=on_list_tools,
        on_call_tool=on_call_tool,
        get_tool_input_schema=lambda name: runtime.get().input_schema(name),
    )


def _rest_caller(request: Request) -> Principal:
    runtime: _Runtime = request.app.state.runtime
    principal = runtime.get().policy.authenticate(_bearer(request.headers))
    if principal is None:
        raise HTTPException(401, "missing or invalid API key", {"WWW-Authenticate": "Bearer"})
    return principal


Caller = Annotated[Principal, Depends(_rest_caller)]


async def _counter_store(settings: Settings, stack: AsyncExitStack) -> CounterStore:
    url = settings.redis_url.get_secret_value()
    if url == MEMORY_STATE_URL:
        logger.warning("in-memory state: budgets and kill switch are per process (one replica)")
        return MemoryStore()
    redis = Redis.from_url(url)
    stack.push_async_callback(redis.aclose)
    await redis.ping()  # fail fast instead of failing open later
    return RedisStore(redis)


def _redactor(settings: Settings) -> Redactor:
    if settings.redaction_key is None:
        logger.warning("GATEWAY_REDACTION_KEY unset: redaction tokens differ across restarts")
        return Redactor(secrets.token_bytes(32))
    return Redactor(settings.redaction_key.get_secret_value().encode())


def create_app(
    settings: Settings,
    *,
    clock: Callable[[], float] = time.time,
    upstream_targets: dict[str, Any] | None = None,
) -> FastAPI:
    """Build the gateway app. ``upstream_targets`` overrides ``settings.upstreams`` in tests."""
    runtime = _Runtime()
    manager = StreamableHTTPSessionManager(
        app=_mcp_server(runtime),
        json_response=True,
        stateless=True,
        security_settings=TransportSecuritySettings(
            enable_dns_rebinding_protection=True,
            allowed_hosts=settings.allowed_hosts,
            allowed_origins=[],  # server-to-server only: any browser Origin is refused
        ),
    )

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        policy = PolicyEngine.from_yaml(settings.policy_path)
        if (demo := policy.published_demo_principals()) and not settings.allow_demo_keys:
            raise RuntimeError(
                f"policy grants publicly documented demo API keys to {', '.join(demo)}; "
                "replace them, or set GATEWAY_ALLOW_DEMO_KEYS=true for a local demo"
            )
        async with AsyncExitStack() as stack:
            engine = create_engine(settings.database_url)
            stack.push_async_callback(engine.dispose)
            await init_db(engine)
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            targets = upstream_targets or settings.upstreams
            clients = {
                name: await stack.enter_async_context(
                    Client(target, read_timeout_seconds=settings.upstream_timeout_seconds)
                )
                for name, target in targets.items()
            }
            gateway = Gateway(
                policy=policy,
                upstreams=clients,
                budgets=BudgetEnforcer(await _counter_store(settings, stack), clock),
                approvals=ApprovalService(sessions, clock),
                audit=AuditLog(sessions, clock),
                redactor=_redactor(settings),
            )
            await gateway.refresh_catalog()
            runtime.gateway = gateway
            await stack.enter_async_context(manager.run())
            logger.info("gateway ready; upstreams: %s", ", ".join(clients))
            yield
            runtime.gateway = None

    app = FastAPI(title="mcp-policy-gateway", version=__version__, lifespan=lifespan)
    app.state.runtime = runtime
    app.router.routes.append(
        Route(
            "/mcp",
            endpoint=_McpAuth(StreamableHTTPASGIApp(manager), runtime),
            methods=["POST", "GET", "DELETE"],
        )
    )

    @app.exception_handler(GatewayError)
    async def _gateway_error(_request: Request, exc: GatewayError) -> JSONResponse:
        return JSONResponse(
            {"error": exc.code, "message": exc.message}, status_code=exc.status_code
        )

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/approvals")
    async def list_approvals(principal: Caller) -> list[dict[str, Any]]:
        return await runtime.get().list_pending(principal)

    @app.get("/approvals/{approval_id}")
    async def get_approval(principal: Caller, approval_id: APPROVAL_ID) -> dict[str, Any]:
        return await runtime.get().get_approval(principal, approval_id)

    @app.post("/approvals/{approval_id}/approve")
    async def approve(principal: Caller, approval_id: APPROVAL_ID) -> dict[str, Any]:
        return await runtime.get().approve(principal, approval_id)

    @app.post("/approvals/{approval_id}/reject")
    async def reject(principal: Caller, approval_id: APPROVAL_ID) -> dict[str, Any]:
        return await runtime.get().reject(principal, approval_id)

    @app.post("/admin/kill-switch/{session_id}")
    async def kill_switch(principal: Caller, session_id: SESSION_ID) -> dict[str, Any]:
        await runtime.get().kill_session(principal, session_id)
        return {"session_id": session_id, "killed": True}

    @app.get("/admin/audit/verify")
    async def verify_audit(principal: Caller) -> dict[str, Any]:
        return asdict(await runtime.get().verify_audit(principal))

    return app
