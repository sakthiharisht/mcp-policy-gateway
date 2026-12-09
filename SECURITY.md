# Security policy

`mcp-policy-gateway` is security infrastructure, so we treat vulnerability reports as a
priority.

## Reporting a vulnerability

Please **do not open a public issue**. Report privately through GitHub:
**Security → Report a vulnerability** on this repository (private vulnerability reporting).

Include the affected version or commit, a description of the impact, and steps or a
trajectory (see `evals/trajectories.jsonl` for the format) that reproduces it. You should get
an acknowledgement within 3 business days.

## Scope

In scope: any way to bypass tenant isolation, tool or argument policy, redaction, budgets,
the kill switch or the approval flow; audit-log tampering that `verify` does not detect; and
fail-open behavior on misconfiguration. Known residual risks are listed in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#residual-risks-and-operator-responsibilities).

## Supported versions

Only the latest release receives security fixes while the project is pre-1.0.
