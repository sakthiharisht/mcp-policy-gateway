# ADR 0002: Fail-closed, declarative policy with tenant-bound argument schemas

- **Status:** Accepted
- **Date:** 2026-12-09

## Context

Policies need to express which tenant and role may call which tool, how risky each tool is,
and what argument values are acceptable, including "only this tenant's ids" and "read-only
SQL". Platform teams must be able to review them like code. General-purpose policy engines
(OPA/Rego, Cedar) are powerful, but they add a language and a runtime for a problem that is
mostly allowlists plus argument validation.

## Decision

- A YAML file validated by a strict pydantic schema (`extra="forbid"`): tenants, then roles,
  then exact-name tool allowlists, each with a risk class (`READ`, `WRITE_APPROVAL_REQUIRED`,
  `FORBIDDEN`). Tenant-level `deny_tools` globs override any role.
- Arguments are constrained with standard JSON Schema 2020-12. The placeholder `${tenant_id}` is
  bound to each tenant at load time (regex-escaped inside `pattern`). Any argument that
  references it becomes required, and `additionalProperties` defaults to `false`.
- One custom format, `sql-select`, backed by a sqlglot AST check instead of a regex.
- Anything undeclared is denied. Anything ambiguous (unknown placeholder, unknown format, typo'd
  key, role without a declaration) refuses to load.
- Identities (`principals`) live in the same file as SHA-256 hashes of API keys, so a single
  review covers who can do what.

## Consequences

- Policies are diffable and testable in CI (`test_shipped_demo_policy_loads`).
- JSON Schema is familiar and well tooled, but cannot express cross-call conditions such as
  "only tickets assigned to me". Those need upstream support or a future predicate hook.
- YAML anchors (`x-roles`) keep multi-tenant files short without a templating language.
- Moving identities to an IdP later only replaces `authenticate`. Tenant and role stay the
  policy's input.
