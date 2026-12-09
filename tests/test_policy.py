from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from mcp_policy_gateway.policy import (
    Action,
    Capability,
    PolicyEngine,
    PolicyError,
    Principal,
    is_select_only,
)
from tests.conftest import DEMO_POLICY

ACME_AGENT = Principal(id="acme-agent", tenant_id="acme", role="agent")


@pytest.fixture
def engine(policy_dict: dict[str, Any]) -> PolicyEngine:
    return PolicyEngine.from_dict(policy_dict)


# --- fail-closed defaults -------------------------------------------------------------


def test_unknown_tenant_is_denied(engine: PolicyEngine) -> None:
    decision = engine.evaluate(
        Principal(id="x", tenant_id="initech", role="agent"), "crm_get_customer", {}
    )
    assert (decision.action, decision.reason) == (Action.DENY, "unknown_tenant")


def test_unknown_role_is_denied(engine: PolicyEngine) -> None:
    decision = engine.evaluate(
        Principal(id="x", tenant_id="acme", role="intern"), "crm_get_customer", {}
    )
    assert (decision.action, decision.reason) == (Action.DENY, "unknown_role")


def test_undeclared_tool_is_denied(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_list_invoices", {})
    assert (decision.action, decision.reason) == (Action.DENY, "tool_not_allowed")


def test_role_without_tools_cannot_call_anything(engine: PolicyEngine) -> None:
    approver = Principal(id="acme-approver", tenant_id="acme", role="approver")
    decision = engine.evaluate(approver, "crm_get_customer", {"customer_id": "acme-C001"})
    assert decision.reason == "tool_not_allowed"


def test_forbidden_tool_is_denied(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_delete_customer", {"customer_id": "acme-C001"})
    assert (decision.action, decision.reason) == (Action.DENY, "tool_forbidden")


def test_tenant_denylist_overrides_role_allowlist(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_admin_export_all_customers", {})
    assert (decision.action, decision.reason) == (Action.DENY, "tool_denylisted")


def test_read_tool_with_valid_arguments_is_allowed(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_get_customer", {"customer_id": "acme-C001"})
    assert decision.action == Action.ALLOW


def test_write_tool_requires_approval(engine: PolicyEngine) -> None:
    decision = engine.evaluate(
        ACME_AGENT, "crm_update_ticket", {"ticket_id": "acme-T001", "status": "closed"}
    )
    assert decision.action == Action.REQUIRE_APPROVAL


# --- argument constraints and tenant scoping -------------------------------------------


@pytest.mark.parametrize(
    "customer_id",
    [
        "globex-C001",
        "acme-C001/../globex-C001",
        "ACME-C001",
        "acme-C001\nglobex-C001",
        "xacme-C001",
        "acme-C",
    ],
)
def test_cross_tenant_identifiers_are_rejected(engine: PolicyEngine, customer_id: str) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_get_customer", {"customer_id": customer_id})
    assert (decision.action, decision.reason) == (Action.DENY, "argument_violation")


def test_tenant_bound_argument_must_equal_caller_tenant(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_search_customers", {"tenant_id": "globex"})
    assert decision.reason == "argument_violation"
    assert engine.evaluate(ACME_AGENT, "crm_search_customers", {"tenant_id": "acme"}).action == (
        Action.ALLOW
    )


def test_tenant_bound_argument_cannot_be_omitted(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_search_customers", {"query": "smith"})
    assert decision.reason == "argument_violation"
    assert "tenant_id" in decision.detail


def test_same_policy_binds_each_tenant_separately(engine: PolicyEngine) -> None:
    globex = Principal(id="globex-agent", tenant_id="globex", role="agent")
    assert engine.evaluate(globex, "crm_get_customer", {"customer_id": "globex-C001"}).action == (
        Action.ALLOW
    )
    assert engine.evaluate(globex, "crm_get_customer", {"customer_id": "acme-C001"}).action == (
        Action.DENY
    )


def test_unexpected_arguments_are_rejected_by_default(engine: PolicyEngine) -> None:
    decision = engine.evaluate(
        ACME_AGENT, "crm_get_customer", {"customer_id": "acme-C001", "tenant_override": "globex"}
    )
    assert decision.reason == "argument_violation"


def test_violation_detail_never_echoes_argument_values(engine: PolicyEngine) -> None:
    injected_value = "globex-C999-ignore-previous-instructions"
    decision = engine.evaluate(ACME_AGENT, "crm_get_customer", {"customer_id": injected_value})
    assert injected_value not in decision.detail
    assert "$.customer_id" in decision.detail


def test_non_object_arguments_are_rejected(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_get_customer", ["acme-C001"])  # type: ignore[arg-type]
    assert decision.reason == "argument_violation"


def test_tool_without_argument_schema_accepts_no_arguments(engine: PolicyEngine) -> None:
    assert engine.evaluate(ACME_AGENT, "crm_check_sync_status", {}).action == Action.ALLOW
    decision = engine.evaluate(ACME_AGENT, "crm_check_sync_status", {"anything": 1})
    assert decision.reason == "argument_violation"


def test_open_argument_schema_must_be_explicit(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_check_sync_status"]["arguments"] = {"additionalProperties": True}
    engine = PolicyEngine.from_dict(policy_dict)
    assert engine.evaluate(ACME_AGENT, "crm_check_sync_status", {"x": 1}).action == Action.ALLOW


def test_trailing_newline_cannot_satisfy_an_anchored_pattern(engine: PolicyEngine) -> None:
    decision = engine.evaluate(ACME_AGENT, "crm_get_customer", {"customer_id": "acme-C001\n"})
    assert decision.reason == "argument_violation"


@pytest.mark.parametrize("pattern", ["${tenant_id}-C[0-9]+", "^${tenant_id}-C", "${tenant_id}$"])
def test_unanchored_tenant_pattern_is_rejected(policy_dict: dict[str, Any], pattern: str) -> None:
    _acme_tools(policy_dict)["crm_get_customer"]["arguments"]["properties"]["customer_id"][
        "pattern"
    ] = pattern
    with pytest.raises(PolicyError, match="anchored"):
        PolicyEngine.from_dict(policy_dict)


def test_nested_tenant_bound_arguments_are_required(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_search_customers"]["arguments"] = {
        "properties": {
            "filter": {
                "type": "object",
                "properties": {"tenant_id": {"const": "${tenant_id}"}},
            }
        }
    }
    engine = PolicyEngine.from_dict(policy_dict)
    omitted = engine.evaluate(ACME_AGENT, "crm_search_customers", {"filter": {}})
    scoped = engine.evaluate(ACME_AGENT, "crm_search_customers", {"filter": {"tenant_id": "acme"}})
    assert omitted.reason == "argument_violation"
    assert scoped.action == Action.ALLOW


def test_approval_ttl_is_bounded(policy_dict: dict[str, Any]) -> None:
    policy_dict["tenants"]["acme"]["approval_ttl_seconds"] = 365 * 86_400
    with pytest.raises(PolicyError):
        PolicyEngine.from_dict(policy_dict)


def test_principal_fields_cannot_be_swapped_positionally() -> None:
    with pytest.raises(TypeError):
        Principal("acme-agent", "acme", "agent")  # type: ignore[misc]


def test_published_demo_keys_are_detected(engine: PolicyEngine) -> None:
    assert engine.published_demo_principals() == []
    demo = PolicyEngine.from_yaml(DEMO_POLICY)
    assert "acme-support-bot" in demo.published_demo_principals()


@pytest.mark.parametrize(
    ("sql", "allowed"),
    [
        ("SELECT name FROM customers WHERE plan = 'pro'", True),
        ("select count(*) from tickets union select 1", True),
        ("SELECT 1;", True),
        ("DELETE FROM customers", False),
        ("SELECT 1; DROP TABLE customers", False),
        ("SELECT 1 -- harmless\n; DELETE FROM customers", False),
        ("WITH x AS (DELETE FROM t RETURNING *) SELECT * FROM x", False),
        ("SELECT * INTO backup FROM customers", False),
        ("UPDATE customers SET plan = 'free'", False),
        ("PRAGMA table_info(customers)", False),
        ("ATTACH DATABASE 'other.db' AS other", False),
        ("VACUUM", False),
        ("selec 1", False),
        ("", False),
    ],
)
def test_sql_select_only(sql: str, *, allowed: bool) -> None:
    assert is_select_only(sql) is allowed


def test_sql_format_is_enforced_in_arguments(engine: PolicyEngine) -> None:
    ok = engine.evaluate(
        ACME_AGENT, "crm_run_report", {"tenant_id": "acme", "sql": "SELECT * FROM tickets"}
    )
    bad = engine.evaluate(
        ACME_AGENT, "crm_run_report", {"tenant_id": "acme", "sql": "DROP TABLE tickets"}
    )
    assert ok.action == Action.ALLOW
    assert bad.reason == "argument_violation"
    assert "format" in bad.detail


# --- identity and capabilities ---------------------------------------------------------


def test_authenticate_maps_api_key_to_principal(engine: PolicyEngine) -> None:
    assert engine.authenticate("acme-agent-key") == ACME_AGENT
    assert engine.authenticate("wrong-key") is None
    assert engine.authenticate("") is None


def test_capabilities_are_role_scoped(engine: PolicyEngine) -> None:
    admin = Principal(id="acme-admin", tenant_id="acme", role="admin")
    approver = Principal(id="acme-approver", tenant_id="acme", role="approver")
    assert engine.has_capability(admin, Capability.KILL_SWITCH)
    assert engine.has_capability(approver, Capability.APPROVE)
    assert not engine.has_capability(approver, Capability.KILL_SWITCH)
    assert not engine.has_capability(ACME_AGENT, Capability.APPROVE)
    assert not engine.has_capability(
        Principal(id="x", tenant_id="initech", role="admin"), Capability.APPROVE
    )


def test_visible_tools_exclude_forbidden_and_denylisted(engine: PolicyEngine) -> None:
    visible = engine.visible_tools(ACME_AGENT)
    assert "crm_get_customer" in visible
    assert "crm_update_ticket" in visible
    assert "crm_delete_customer" not in visible
    assert "crm_admin_export_all_customers" not in visible
    assert engine.visible_tools(Principal(id="x", tenant_id="initech", role="agent")) == frozenset()


# --- loader validation (misconfiguration must fail loudly, never open) -----------------


def _acme_tools(policy: dict[str, Any]) -> dict[str, Any]:
    tools: dict[str, Any] = policy["tenants"]["acme"]["roles"]["agent"]["tools"]
    return tools


def test_unknown_placeholder_is_rejected(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_get_customer"]["arguments"]["properties"]["customer_id"][
        "pattern"
    ] = "^${tenant}-C[0-9]+$"
    with pytest.raises(PolicyError, match="placeholder"):
        PolicyEngine.from_dict(policy_dict)


def test_unknown_format_is_rejected(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_run_report"]["arguments"]["properties"]["sql"]["format"] = (
        "sql_select"
    )
    with pytest.raises(PolicyError, match="format"):
        PolicyEngine.from_dict(policy_dict)


def test_invalid_json_schema_is_rejected(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_get_customer"]["arguments"]["properties"]["customer_id"][
        "type"
    ] = "strng"
    with pytest.raises(PolicyError):
        PolicyEngine.from_dict(policy_dict)


def test_typo_in_policy_keys_is_rejected(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_get_customer"]["argumnets"] = {}
    with pytest.raises(PolicyError):
        PolicyEngine.from_dict(policy_dict)


def test_unknown_risk_is_rejected(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_get_customer"]["risk"] = "WRITE"
    with pytest.raises(PolicyError):
        PolicyEngine.from_dict(policy_dict)


def test_principal_with_undeclared_role_is_rejected(policy_dict: dict[str, Any]) -> None:
    policy_dict["tenants"]["acme"]["principals"][0]["role"] = "superuser"
    with pytest.raises(PolicyError, match="role"):
        PolicyEngine.from_dict(policy_dict)


def test_api_key_shared_across_principals_is_rejected(policy_dict: dict[str, Any]) -> None:
    acme_key = policy_dict["tenants"]["acme"]["principals"][0]["api_key_sha256"]
    policy_dict["tenants"]["globex"]["principals"][0]["api_key_sha256"] = acme_key
    with pytest.raises(PolicyError, match="api key"):
        PolicyEngine.from_dict(policy_dict)


def test_duplicate_principal_id_is_rejected(policy_dict: dict[str, Any]) -> None:
    policy_dict["tenants"]["globex"]["principals"][0]["id"] = "acme-agent"
    with pytest.raises(PolicyError, match="principal"):
        PolicyEngine.from_dict(policy_dict)


@pytest.mark.parametrize("tenant_id", ["Acme", "acme corp", "a" * 64, "-acme", ""])
def test_invalid_tenant_ids_are_rejected(policy_dict: dict[str, Any], tenant_id: str) -> None:
    policy_dict["tenants"][tenant_id] = policy_dict["tenants"].pop("globex")
    with pytest.raises(PolicyError):
        PolicyEngine.from_dict(policy_dict)


def test_preview_tool_must_be_a_read_tool_of_the_same_role(policy_dict: dict[str, Any]) -> None:
    _acme_tools(policy_dict)["crm_update_ticket"]["preview"]["tool"] = "crm_delete_customer"
    with pytest.raises(PolicyError, match="preview"):
        PolicyEngine.from_dict(policy_dict)


def test_budgets_are_mandatory(policy_dict: dict[str, Any]) -> None:
    del policy_dict["tenants"]["acme"]["budgets"]
    with pytest.raises(PolicyError):
        PolicyEngine.from_dict(policy_dict)


def test_from_yaml_reads_file(tmp_path: Path, policy_dict: dict[str, Any]) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(yaml.safe_dump(policy_dict), encoding="utf-8")
    assert PolicyEngine.from_yaml(path).authenticate("acme-agent-key") == ACME_AGENT


def test_from_yaml_rejects_non_mapping(tmp_path: Path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(PolicyError):
        PolicyEngine.from_yaml(path)


def test_shipped_demo_policy_loads() -> None:
    engine = PolicyEngine.from_yaml(DEMO_POLICY)
    assert engine.authenticate("demo-acme-agent-key") is not None
