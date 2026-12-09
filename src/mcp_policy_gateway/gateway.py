"""The enforcement pipeline every agent tool call passes through.

    authenticate (HTTP layer) -> kill switch / circuit breaker / budgets -> policy
    -> secret scan of arguments -> [approval queue] -> upstream -> redact response
    -> charge cost -> audit + span

Every outcome, including blocks, is written to the hash-chained audit log and emitted as
an OpenTelemetry span. Nothing reaches the agent or the audit log unredacted.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from mcp import types
from opentelemetry.trace import StatusCode

from mcp_policy_gateway.approvals import ApprovalStatus
from mcp_policy_gateway.errors import GatewayError
from mcp_policy_gateway.observability import AuditEntry, get_tracer
from mcp_policy_gateway.observability import tracing as attrs
from mcp_policy_gateway.policy import Action, Capability, Principal

if TYPE_CHECKING:
    from collections.abc import Mapping

    from mcp import Client

    from mcp_policy_gateway.approvals import ApprovalService
    from mcp_policy_gateway.budgets import BudgetEnforcer
    from mcp_policy_gateway.db import ApprovalRecord
    from mcp_policy_gateway.observability import AuditLog, ChainVerification
    from mcp_policy_gateway.policy import PolicyEngine, TenantSpec, ToolRule
    from mcp_policy_gateway.redaction import Redactor

logger = logging.getLogger(__name__)

APPROVAL_STATUS_TOOL = "gateway_approval_status"
META_KEY = "mcp-policy-gateway/decision"
CHARS_PER_TOKEN = 4

_APPROVAL_STATUS_DEF = types.Tool(
    name=APPROVAL_STATUS_TOOL,
    description=(
        "Check a request that is waiting for human approval. Pass the approval_id returned "
        "with PENDING_APPROVAL. Once approved, the response includes the tool result."
    ),
    input_schema={
        "type": "object",
        "properties": {"approval_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"}},
        "required": ["approval_id"],
        "additionalProperties": False,
    },
    annotations=types.ToolAnnotations(read_only_hint=True, open_world_hint=False),
)

_BLOCK_MESSAGES = {
    "kill_switch": "This session was stopped by an administrator. Stop and report to the user.",
    "circuit_open": "Circuit breaker is open after too many rapid calls. Stop retrying.",
    "rate_limited": "Too many calls this minute: circuit breaker opened. Stop retrying.",
    "tenant_rate_limited": "Your organisation's call rate limit was reached. Try again later.",
    "session_call_budget_exhausted": "This run has used its tool-call budget. Stop here.",
    "session_cost_budget_exhausted": "This run has used its cost budget. Stop here.",
    "tenant_cost_budget_exhausted": "Your organisation's daily cost budget is used up.",
    "tool_not_allowed": "This tool is not permitted for your role.",
    "tool_forbidden": "This tool is forbidden by policy.",
    "tool_denylisted": "This tool is blocked for your organisation.",
    "argument_violation": "Arguments violate policy (see detail). Only use your own tenant's ids.",
    "secret_in_arguments": "Arguments contain a credential or secret. Remove it and retry.",
    "unknown_tool": "No upstream server provides this tool.",
    "approval_not_found": "No approval with this id exists for you.",
}


class Outcome(StrEnum):
    ALLOWED = "ALLOWED"
    REDACTED = "REDACTED"
    PENDING_APPROVAL = "PENDING_APPROVAL"
    BLOCKED = "BLOCKED"
    ERROR = "ERROR"


@dataclass(frozen=True, slots=True)
class _Verdict:
    outcome: Outcome
    reason: str
    result: types.CallToolResult
    redactions: int = 0
    approval_id: str | None = None


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, UTC).isoformat()


def _json_result(
    body: dict[str, Any], outcome: Outcome, reason: str, *, is_error: bool = False
) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(text=json.dumps(body))],
        structured_content=body,
        is_error=is_error,
        _meta={META_KEY: {"status": outcome.value, "reason": reason}},
    )


def _blocked(reason: str, detail: str = "") -> _Verdict:
    body = {
        "status": Outcome.BLOCKED.value,
        "reason": reason,
        "message": _BLOCK_MESSAGES.get(reason, "Blocked by gateway policy."),
    }
    if detail:
        body["detail"] = detail
    return _Verdict(
        Outcome.BLOCKED, reason, _json_result(body, Outcome.BLOCKED, reason, is_error=True)
    )


def _error(reason: str, message: str) -> _Verdict:
    body = {"status": Outcome.ERROR.value, "reason": reason, "message": message}
    return _Verdict(Outcome.ERROR, reason, _json_result(body, Outcome.ERROR, reason, is_error=True))


class Gateway:
    def __init__(
        self,
        *,
        policy: PolicyEngine,
        upstreams: Mapping[str, Client],
        budgets: BudgetEnforcer,
        approvals: ApprovalService,
        audit: AuditLog,
        redactor: Redactor,
    ) -> None:
        self.policy = policy
        self._upstreams = upstreams
        self._budgets = budgets
        self._approvals = approvals
        self._audit = audit
        self._redactor = redactor
        self._tools: dict[str, tuple[Client, types.Tool]] = {}

    # --- catalog -----------------------------------------------------------------------

    async def refresh_catalog(self) -> None:
        """Index upstream tools by name; a name served twice is a fatal misconfiguration."""
        catalog: dict[str, tuple[Client, types.Tool]] = {}
        for upstream_name, client in self._upstreams.items():
            cursor: str | None = None
            while True:
                page = await client.list_tools(cursor=cursor)
                for tool in page.tools:
                    if tool.name in catalog or tool.name == APPROVAL_STATUS_TOOL:
                        raise RuntimeError(
                            f"tool {tool.name!r} from upstream {upstream_name!r} collides "
                            "with another tool; tool names must be unique across upstreams"
                        )
                    catalog[tool.name] = (client, tool)
                cursor = page.next_cursor
                if not cursor:
                    break
        self._tools = catalog

    def list_tools(self, principal: Principal) -> list[types.Tool]:
        """Least privilege: callers only see tools their role may invoke."""
        visible = self.policy.visible_tools(principal)
        tools = [
            # Output schemas are dropped: redacted values may no longer match them.
            tool.model_copy(update={"output_schema": None, "meta": None})
            for name, (_, tool) in sorted(self._tools.items())
            if name in visible
        ]
        return [*tools, _APPROVAL_STATUS_DEF]

    def input_schema(self, name: str) -> dict[str, Any] | None:
        if name == APPROVAL_STATUS_TOOL:
            return _APPROVAL_STATUS_DEF.input_schema
        entry = self._tools.get(name)
        return entry[1].input_schema if entry else None

    # --- tool calls --------------------------------------------------------------------

    async def call_tool(
        self, principal: Principal, session_id: str, name: str, arguments: dict[str, Any]
    ) -> types.CallToolResult:
        started = time.perf_counter()
        scan = self._redactor.redact(arguments)
        span_attrs = {
            attrs.GEN_AI_OPERATION: "execute_tool",
            attrs.GEN_AI_TOOL_NAME: name,
            attrs.MCP_TOOL_NAME: name,
            attrs.TENANT_ID: principal.tenant_id,
            attrs.SESSION_ID: session_id,
        }
        with get_tracer().start_as_current_span(
            f"execute_tool {name}", attributes=span_attrs
        ) as span:
            verdict = await self._enforce(principal, session_id, name, arguments, scan.has_secrets)
            latency_ms = (time.perf_counter() - started) * 1000
            span.set_attributes(
                {
                    attrs.POLICY_DECISION: verdict.outcome.value,
                    attrs.POLICY_REASON: verdict.reason,
                    attrs.REDACTION_COUNT: verdict.redactions,
                    attrs.LATENCY_MS: latency_ms,
                }
            )
            if verdict.outcome is Outcome.ERROR:
                span.set_status(StatusCode.ERROR, verdict.reason)
            await self._audit.append(
                AuditEntry(
                    tenant_id=principal.tenant_id,
                    session_id=session_id,
                    principal_id=principal.id,
                    tool=name,
                    decision=verdict.outcome.value.lower(),
                    reason=verdict.reason,
                    arguments=scan.value,
                    redaction_count=verdict.redactions + scan.count,
                    latency_ms=latency_ms,
                    approval_id=verdict.approval_id,
                )
            )
        return verdict.result

    async def _enforce(
        self,
        principal: Principal,
        session_id: str,
        name: str,
        arguments: dict[str, Any],
        has_secrets: bool,  # noqa: FBT001
    ) -> _Verdict:
        tenant = self.policy.tenant(principal.tenant_id)
        if tenant is None:
            return _blocked("unknown_tenant")
        if reason := await self._budgets.admit(principal.tenant_id, session_id, tenant.budgets):
            return _blocked(reason)
        if name == APPROVAL_STATUS_TOOL:
            return await self._approval_status(principal, arguments)
        decision = self.policy.evaluate(principal, name, arguments)
        if decision.action is Action.DENY:
            return _blocked(decision.reason, decision.detail)
        if has_secrets:
            return _blocked("secret_in_arguments")
        if name not in self._tools:
            return _blocked("unknown_tool")
        if decision.action is Action.REQUIRE_APPROVAL:
            return await self._request_approval(principal, session_id, name, arguments, tenant)
        return await self._forward(principal.tenant_id, session_id, name, arguments)

    async def _forward(
        self, tenant_id: str, session_id: str, name: str, arguments: dict[str, Any]
    ) -> _Verdict:
        client, _ = self._tools[name]
        try:
            upstream = await client.call_tool(name, arguments)
        except Exception:
            logger.exception("upstream call to %s failed", name)
            return _error("upstream_error", "The upstream server failed. Try again later.")

        content: list[types.ContentBlock] = []
        tokens: set[str] = set()  # text and structured content repeat the same values
        withheld = 0
        for block in upstream.content:
            if isinstance(block, types.TextContent):
                text = self._redactor.redact(block.text)
                tokens.update(f.token for f in text.findings)
                content.append(types.TextContent(text=text.value))
            else:  # images, audio and embedded resources cannot be scanned: withhold them
                withheld += 1
                content.append(
                    types.TextContent(text=f"[{block.type} content withheld by mcp-policy-gateway]")
                )
        structured = self._redactor.redact(upstream.structured_content)
        tokens.update(f.token for f in structured.findings)
        redactions = len(tokens) + withheld

        outcome = Outcome.REDACTED if redactions else Outcome.ALLOWED
        reason = "upstream_tool_error" if upstream.is_error else "allowed"
        result = types.CallToolResult(
            content=content,
            structured_content=structured.value,
            is_error=upstream.is_error,
            _meta={META_KEY: {"status": outcome.value, "reason": reason, "redactions": redactions}},
        )
        await self._budgets.charge(tenant_id, session_id, self._estimate_cost(arguments, result))
        return _Verdict(outcome, reason, result, redactions)

    def _estimate_cost(self, arguments: dict[str, Any], result: types.CallToolResult) -> float:
        chars = len(json.dumps(arguments)) + len(result.model_dump_json())
        return chars / CHARS_PER_TOKEN / 1000 * self.policy.policy.pricing.usd_per_1k_tokens

    # --- approvals ---------------------------------------------------------------------

    async def _request_approval(
        self,
        principal: Principal,
        session_id: str,
        name: str,
        arguments: dict[str, Any],
        tenant: TenantSpec,
    ) -> _Verdict:
        preview = {
            "arguments": self._redactor.redact(arguments).value,
            "diff": await self._diff_preview(
                principal, self.policy.rule(principal, name), arguments
            ),
        }
        record = await self._approvals.create(
            principal=principal,
            session_id=session_id,
            tool=name,
            arguments=arguments,
            preview=preview,
            ttl_seconds=tenant.approval_ttl_seconds,
        )
        body = {
            "status": Outcome.PENDING_APPROVAL.value,
            "approval_id": record.id,
            "expires_at": _iso(record.expires_at),
            "message": (
                f"{name} needs human approval. Do not retry it; call {APPROVAL_STATUS_TOOL} "
                "with this approval_id to get the outcome."
            ),
        }
        result = _json_result(body, Outcome.PENDING_APPROVAL, "approval_required")
        return _Verdict(
            Outcome.PENDING_APPROVAL, "approval_required", result, approval_id=record.id
        )

    async def _diff_preview(
        self, principal: Principal, rule: ToolRule | None, arguments: dict[str, Any]
    ) -> dict[str, Any] | None:
        """Show approvers current -> proposed values, read via the policy's preview tool."""
        if rule is None or rule.preview is None or rule.preview.tool not in self._tools:
            return None
        keys = rule.preview.args
        preview_args = {k: arguments[k] for k in keys if k in arguments}
        if (
            self.policy.evaluate(principal, rule.preview.tool, preview_args).action
            is not Action.ALLOW
        ):
            return None
        client, _ = self._tools[rule.preview.tool]
        try:
            current = await client.call_tool(rule.preview.tool, preview_args)
        except Exception:
            logger.warning("diff preview via %s failed", rule.preview.tool, exc_info=True)
            return None
        state = current.structured_content
        if current.is_error or not isinstance(state, dict):
            return None
        diff = {
            key: {"from": state.get(key), "to": value}
            for key, value in arguments.items()
            if key not in keys and state.get(key) != value
        }
        redacted: dict[str, Any] = self._redactor.redact(diff).value
        return redacted

    async def _approval_status(self, principal: Principal, arguments: dict[str, Any]) -> _Verdict:
        approval_id = arguments.get("approval_id")
        record = (
            await self._approvals.get(principal.tenant_id, approval_id)
            if isinstance(approval_id, str)
            else None
        )
        if record is None or record.requester_id != principal.id:
            return _blocked("approval_not_found")
        body: dict[str, Any] = {
            "approval_id": record.id,
            "tool": record.tool,
            "status": record.status,
            "expires_at": _iso(record.expires_at),
        }
        if record.result is not None:
            body["result"] = record.result
        return _Verdict(
            Outcome.ALLOWED,
            "approval_status",
            _json_result(body, Outcome.ALLOWED, "approval_status"),
        )

    def _require(self, principal: Principal, capability: Capability) -> None:
        if not self.policy.has_capability(principal, capability):
            raise GatewayError(403, "missing_capability", f"role lacks the {capability} capability")

    async def list_pending(self, approver: Principal) -> list[dict[str, Any]]:
        self._require(approver, Capability.APPROVE)
        return [_approval_view(r) for r in await self._approvals.list_pending(approver.tenant_id)]

    async def get_approval(self, approver: Principal, approval_id: str) -> dict[str, Any]:
        self._require(approver, Capability.APPROVE)
        record = await self._approvals.get(approver.tenant_id, approval_id)
        if record is None:
            raise GatewayError(404, "approval_not_found", "approval not found")
        return _approval_view(record)

    async def approve(self, approver: Principal, approval_id: str) -> dict[str, Any]:
        """Consume an approval and execute the stored call exactly once."""
        started = time.perf_counter()
        try:
            record = await self._claim(approver, approval_id)
        except GatewayError as exc:
            await self._audit_decision(approver, approval_id, "blocked", exc.code, started)
            raise

        requester = Principal(
            id=record.requester_id, tenant_id=record.tenant_id, role=record.requester_role
        )
        decision = self.policy.evaluate(requester, record.tool, record.arguments)
        if decision.action is Action.DENY:  # the policy changed while the request waited
            verdict = _blocked(decision.reason, decision.detail)
        else:
            verdict = await self._forward(
                record.tenant_id, record.session_id, record.tool, record.arguments
            )
        succeeded = verdict.outcome in (Outcome.ALLOWED, Outcome.REDACTED)
        status = ApprovalStatus.EXECUTED if succeeded else ApprovalStatus.FAILED
        payload = verdict.result.model_dump(mode="json", by_alias=True, exclude_none=True)
        await self._approvals.finish(record.id, status, payload)
        await self._audit_decision(
            approver,
            record.id,
            verdict.outcome.value.lower(),
            f"approved; requested_by={record.requester_id}; {verdict.reason}",
            started,
            record=record,
            redactions=verdict.redactions,
        )
        return {"approval_id": record.id, "status": status.value, "result": payload}

    async def _claim(self, approver: Principal, approval_id: str) -> ApprovalRecord:
        self._require(approver, Capability.APPROVE)
        pending = await self._approvals.get(approver.tenant_id, approval_id)
        if pending and await self._budgets.is_killed(pending.tenant_id, pending.session_id):
            await self._approvals.cancel(pending.tenant_id, pending.id)
            raise GatewayError(409, "session_killed", "the requesting session was killed")
        return await self._approvals.claim(approver, approval_id)

    async def reject(self, approver: Principal, approval_id: str) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            self._require(approver, Capability.APPROVE)
            record = await self._approvals.reject(approver, approval_id)
        except GatewayError as exc:
            await self._audit_decision(approver, approval_id, "blocked", exc.code, started)
            raise
        await self._audit_decision(
            approver, record.id, "blocked", "rejected_by_approver", started, record=record
        )
        return _approval_view(record)

    async def _audit_decision(
        self,
        actor: Principal,
        approval_id: str,
        decision: str,
        reason: str,
        started: float,
        *,
        record: ApprovalRecord | None = None,
        redactions: int = 0,
    ) -> None:
        await self._audit.append(
            AuditEntry(
                tenant_id=actor.tenant_id,
                session_id=record.session_id if record else "-",
                principal_id=actor.id,
                tool=record.tool if record else "approval",
                decision=decision,
                reason=reason,
                arguments=record.preview["arguments"] if record else {},
                redaction_count=redactions,
                latency_ms=(time.perf_counter() - started) * 1000,
                approval_id=approval_id[:32],
            )
        )

    # --- admin -------------------------------------------------------------------------

    async def kill_session(self, admin: Principal, session_id: str) -> None:
        self._require(admin, Capability.KILL_SWITCH)
        await self._budgets.kill(admin.tenant_id, session_id)
        await self._audit.append(
            AuditEntry(
                tenant_id=admin.tenant_id,
                session_id=session_id,
                principal_id=admin.id,
                tool="kill_switch",
                decision="allowed",
                reason="session_killed",
                arguments={},
                redaction_count=0,
                latency_ms=0.0,
            )
        )

    async def verify_audit(self, admin: Principal) -> ChainVerification:
        self._require(admin, Capability.AUDIT)
        return await self._audit.verify(admin.tenant_id)


def _approval_view(record: ApprovalRecord) -> dict[str, Any]:
    """What approvers see: full context, redacted arguments and diff, never raw values."""
    return {
        "approval_id": record.id,
        "status": record.status,
        "tool": record.tool,
        "requester_id": record.requester_id,
        "session_id": record.session_id,
        "created_at": _iso(record.created_at),
        "expires_at": _iso(record.expires_at),
        "arguments": record.preview["arguments"],
        "diff": record.preview["diff"],
        "decided_by": record.decided_by,
    }
