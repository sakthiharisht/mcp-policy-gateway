"""Fail-closed evaluation of the declarative policy.

Evaluation order: tenant -> role -> tenant denylist -> role allowlist -> risk -> arguments.
Anything not explicitly allowed is denied.
"""

from __future__ import annotations

import fnmatch
import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import TYPE_CHECKING, Any

import yaml
from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError, best_match
from pydantic import ValidationError

from mcp_policy_gateway.policy.models import Capability, PolicyFile, Risk, TenantSpec, ToolRule
from mcp_policy_gateway.policy.sql import is_select_only

if TYPE_CHECKING:
    from pathlib import Path

TENANT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
TENANT_PLACEHOLDER = "${tenant_id}"
_PLACEHOLDER_RE = re.compile(r"\$\{[^}]*\}")

FORMAT_CHECKER = FormatChecker()

# SHA-256 of the demo keys published in .env.example: never valid outside the demo.
PUBLISHED_DEMO_KEY_SHA256 = frozenset(
    {
        "deae3cc4b133907a67ad92295bc77ba40f0ec5f2c72b1edc236e225302048657",
        "9b0b9001683117cccf4e65fff850a57abf3378dfc6562fabefded41f84558840",
        "48a1a3652f2b9f8240fa9a6c8fa269c1f198d9aee820f9d3f28117c9ca346af4",
        "5c87d39d8b668128a1e0aaf078f95407bbdbf2bd1fe3ceac4959781ac1a528fd",
        "60900b2c1547ca239e0fe2f2e7359683657bdb4c5dc793813c74a86668257d46",
        "8eca63d6ef900e851991cc43620492b3e21210d2c290bfb5f3b4b0b16d7b7b7d",
    }
)


@FORMAT_CHECKER.checks("sql-select")
def _check_sql_select(instance: object) -> bool:
    return isinstance(instance, str) and is_select_only(instance)


class PolicyError(ValueError):
    """The policy file is invalid; the gateway must refuse to start."""


class Action(StrEnum):
    ALLOW = "allow"
    REQUIRE_APPROVAL = "require_approval"
    DENY = "deny"


@dataclass(frozen=True, slots=True, kw_only=True)
class Principal:
    id: str
    tenant_id: str
    role: str


@dataclass(frozen=True, slots=True)
class Decision:
    action: Action
    reason: str
    detail: str = ""


def _deny(reason: str, detail: str = "") -> Decision:
    return Decision(Action.DENY, reason, detail)


class PolicyEngine:
    def __init__(self, policy: PolicyFile) -> None:
        self.policy = policy
        self._principals_by_key: dict[str, Principal] = {}
        self._validators: dict[tuple[str, str, str], Draft202012Validator] = {}
        self._compile()

    @classmethod
    def from_dict(cls, data: object) -> PolicyEngine:
        try:
            policy = PolicyFile.model_validate(data)
        except ValidationError as exc:
            raise PolicyError(f"invalid policy: {exc}") from exc
        return cls(policy)

    @classmethod
    def from_yaml(cls, path: Path) -> PolicyEngine:
        with path.open(encoding="utf-8") as fh:
            return cls.from_dict(yaml.safe_load(fh))

    # --- queries ---------------------------------------------------------------------

    def authenticate(self, api_key: str) -> Principal | None:
        if not api_key:
            return None
        return self._principals_by_key.get(hashlib.sha256(api_key.encode()).hexdigest())

    def published_demo_principals(self) -> list[str]:
        """Principals whose API key is one of the publicly documented demo keys."""
        return [
            p.id
            for tenant in self.policy.tenants.values()
            for p in tenant.principals
            if p.api_key_sha256 in PUBLISHED_DEMO_KEY_SHA256
        ]

    def tenant(self, tenant_id: str) -> TenantSpec | None:
        return self.policy.tenants.get(tenant_id)

    def rule(self, principal: Principal, tool: str) -> ToolRule | None:
        tenant = self.tenant(principal.tenant_id)
        role = tenant.roles.get(principal.role) if tenant else None
        return role.tools.get(tool) if role else None

    def has_capability(self, principal: Principal, capability: Capability) -> bool:
        tenant = self.tenant(principal.tenant_id)
        role = tenant.roles.get(principal.role) if tenant else None
        return role is not None and capability in role.capabilities

    def visible_tools(self, principal: Principal) -> frozenset[str]:
        """Tools the principal could ever call (argument checks aside)."""
        tenant = self.tenant(principal.tenant_id)
        role = tenant.roles.get(principal.role) if tenant else None
        if tenant is None or role is None:
            return frozenset()
        return frozenset(
            tool
            for tool, rule in role.tools.items()
            if rule.risk is not Risk.FORBIDDEN and not _denylisted(tenant, tool)
        )

    def evaluate(self, principal: Principal, tool: str, arguments: object) -> Decision:
        tenant = self.tenant(principal.tenant_id)
        if tenant is None:
            return _deny("unknown_tenant")
        role = tenant.roles.get(principal.role)
        if role is None:
            return _deny("unknown_role")
        if _denylisted(tenant, tool):
            return _deny("tool_denylisted")
        rule = role.tools.get(tool)
        if rule is None:
            return _deny("tool_not_allowed")
        if rule.risk is Risk.FORBIDDEN:
            return _deny("tool_forbidden")
        if not isinstance(arguments, Mapping):
            return _deny("argument_violation", "$ must be an object")
        validator = self._validators.get((principal.tenant_id, principal.role, tool))
        if validator is not None:
            error = best_match(validator.iter_errors(dict(arguments)))
            if error is not None:
                # Never echo argument values: they are attacker-controlled and may hold PII.
                detail = f"{error.json_path} violates '{error.validator}'"
                if error.validator == "required":
                    detail += f" ({error.message})"
                return _deny("argument_violation", detail)
        if rule.risk is Risk.WRITE_APPROVAL_REQUIRED:
            return Decision(Action.REQUIRE_APPROVAL, "approval_required")
        return Decision(Action.ALLOW, "allowed")

    # --- compilation -----------------------------------------------------------------

    def _compile(self) -> None:
        principal_ids: set[str] = set()
        for tenant_id, tenant in self.policy.tenants.items():
            if not TENANT_ID_RE.fullmatch(tenant_id):
                raise PolicyError(f"invalid tenant id {tenant_id!r}: use [a-z0-9-], max 63 chars")
            for role_name, role in tenant.roles.items():
                for tool, rule in role.tools.items():
                    where = f"tenants.{tenant_id}.roles.{role_name}.tools.{tool}"
                    if not TOOL_NAME_RE.fullmatch(tool):
                        raise PolicyError(f"{where}: invalid tool name")
                    if rule.preview is not None:
                        preview_rule = role.tools.get(rule.preview.tool)
                        if preview_rule is None or preview_rule.risk is not Risk.READ:
                            raise PolicyError(
                                f"{where}: preview tool must be a READ tool of the same role"
                            )
                    if rule.risk is not Risk.FORBIDDEN:  # no schema = no arguments accepted
                        self._validators[(tenant_id, role_name, tool)] = _compile_arguments(
                            rule.arguments or {}, tenant_id, where
                        )
            for principal in tenant.principals:
                if principal.role not in tenant.roles:
                    raise PolicyError(
                        f"principal {principal.id!r} references undeclared role {principal.role!r}"
                    )
                if principal.id in principal_ids:
                    raise PolicyError(f"duplicate principal id {principal.id!r}")
                if principal.api_key_sha256 in self._principals_by_key:
                    raise PolicyError(f"api key hash of principal {principal.id!r} is reused")
                principal_ids.add(principal.id)
                self._principals_by_key[principal.api_key_sha256] = Principal(
                    id=principal.id, tenant_id=tenant_id, role=principal.role
                )


def _denylisted(tenant: TenantSpec, tool: str) -> bool:
    return any(fnmatch.fnmatchcase(tool, pattern) for pattern in tenant.deny_tools)


def _compile_arguments(raw: dict[str, Any], tenant_id: str, where: str) -> Draft202012Validator:
    for placeholder in _PLACEHOLDER_RE.findall(repr(raw)):
        if placeholder != TENANT_PLACEHOLDER:
            raise PolicyError(f"{where}: unknown placeholder {placeholder}")

    schema: dict[str, Any] = _bind_tenant(_harden(raw, where), tenant_id)
    # Secure defaults: arguments are an object and undeclared arguments are rejected.
    schema.setdefault("type", "object")
    schema.setdefault("additionalProperties", False)

    _check_formats(schema, where)
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        raise PolicyError(f"{where}: invalid argument schema: {exc.message}") from exc
    return Draft202012Validator(schema, format_checker=FORMAT_CHECKER)


_SCHEMA_MAPS = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}


def _ends_anchored(pattern: str) -> bool:
    if pattern.endswith(r"\Z"):
        return True
    trailing = len(pattern[:-1]) - len(pattern[:-1].rstrip("\\"))
    return pattern.endswith("$") and trailing % 2 == 0


def _harden(node: Any, where: str, *, schema: bool = True) -> Any:  # noqa: ANN401
    """Make tenant-bound properties required at every level and close regex footguns.

    Python's ``$`` also matches before a trailing newline, so a final ``$`` becomes ``\\Z``;
    a tenant-bound pattern that is not anchored at both ends would match inside other ids.
    """
    if isinstance(node, list):
        return [_harden(v, where) for v in node]
    if not isinstance(node, dict):
        return node
    if not schema:  # a name -> subschema mapping such as `properties`
        return {k: _harden(v, where) for k, v in node.items()}
    out = {k: _harden(v, where, schema=k not in _SCHEMA_MAPS) for k, v in node.items()}
    properties = node.get("properties")
    if isinstance(properties, dict):
        bound = {name for name, sub in properties.items() if TENANT_PLACEHOLDER in repr(sub)}
        if bound:
            out["required"] = sorted(set(node.get("required", [])) | bound)
    pattern = node.get("pattern")
    if isinstance(pattern, str):
        anchored = pattern.startswith("^") and _ends_anchored(pattern)
        if TENANT_PLACEHOLDER in pattern and not anchored:
            raise PolicyError(f"{where}: tenant-bound pattern {pattern!r} must be anchored ^...$")
        if pattern.endswith("$") and _ends_anchored(pattern):
            out["pattern"] = pattern[:-1] + r"\Z"
    return out


def _bind_tenant(node: Any, tenant_id: str, key: str | None = None) -> Any:  # noqa: ANN401
    if isinstance(node, dict):
        return {k: _bind_tenant(v, tenant_id, k) for k, v in node.items()}
    if isinstance(node, list):
        return [_bind_tenant(v, tenant_id) for v in node]
    if isinstance(node, str):
        value = re.escape(tenant_id) if key == "pattern" else tenant_id
        return node.replace(TENANT_PLACEHOLDER, value)
    return node


def _check_formats(node: Any, where: str) -> None:  # noqa: ANN401
    """Unknown formats are silently ignored by JSON Schema: reject them instead."""
    if isinstance(node, dict):
        fmt = node.get("format")
        if isinstance(fmt, str) and fmt not in FORMAT_CHECKER.checkers:
            raise PolicyError(f"{where}: unsupported format {fmt!r}")
        for value in node.values():
            _check_formats(value, where)
    elif isinstance(node, list):
        for value in node:
            _check_formats(value, where)
