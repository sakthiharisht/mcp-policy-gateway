"""Pydantic schema for the declarative policy file.

Every model forbids unknown keys, so a typo in a policy is a load error rather than a
silently ignored (and therefore fail-open) rule.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, PositiveFloat, PositiveInt, model_validator


class Risk(StrEnum):
    READ = "READ"
    WRITE_APPROVAL_REQUIRED = "WRITE_APPROVAL_REQUIRED"
    FORBIDDEN = "FORBIDDEN"


class Capability(StrEnum):
    APPROVE = "approve"
    KILL_SWITCH = "kill_switch"
    AUDIT = "audit"


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PreviewSpec(_Strict):
    """A READ tool the gateway calls to show approvers the current state of a record."""

    tool: str
    args: list[str] = Field(min_length=1)


class ToolRule(_Strict):
    risk: Risk
    arguments: dict[str, Any] | None = None
    preview: PreviewSpec | None = None


class RoleSpec(_Strict):
    tools: dict[str, ToolRule] = {}
    capabilities: frozenset[Capability] = frozenset()


class PrincipalSpec(_Strict):
    id: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    role: str
    api_key_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class SessionBudget(_Strict):
    max_calls: PositiveInt
    max_calls_per_minute: PositiveInt
    max_cost_usd: PositiveFloat
    breaker_cooldown_seconds: PositiveInt


class TenantBudget(_Strict):
    max_calls_per_minute: PositiveInt
    max_cost_usd_per_day: PositiveFloat


class Budgets(_Strict):
    session: SessionBudget
    tenant: TenantBudget


class TenantSpec(_Strict):
    budgets: Budgets
    roles: dict[str, RoleSpec]
    principals: list[PrincipalSpec] = []
    deny_tools: list[str] = []
    approval_ttl_seconds: int = Field(default=900, gt=0, le=7 * 86_400)


class Pricing(_Strict):
    usd_per_1k_tokens: PositiveFloat


class PolicyFile(_Strict):
    version: Literal[1]
    pricing: Pricing
    tenants: dict[str, TenantSpec]

    @model_validator(mode="before")
    @classmethod
    def _drop_extension_keys(cls, data: Any) -> Any:  # noqa: ANN401
        """Top-level ``x-*`` keys hold YAML anchors (as in docker-compose); ignore them."""
        if isinstance(data, dict):
            return {k: v for k, v in data.items() if not str(k).startswith("x-")}
        return data
