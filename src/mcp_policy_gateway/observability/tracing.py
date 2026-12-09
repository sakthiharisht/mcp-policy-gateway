"""OpenTelemetry setup and the span attributes the gateway emits for every tool call."""

from __future__ import annotations

import os

from opentelemetry import trace
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

TRACER_NAME = "mcp_policy_gateway"

# GenAI semantic conventions plus gateway-specific attributes.
GEN_AI_OPERATION = "gen_ai.operation.name"
GEN_AI_TOOL_NAME = "gen_ai.tool.name"
MCP_TOOL_NAME = "mcp.tool.name"
TENANT_ID = "tenant.id"
SESSION_ID = "session.id"
POLICY_DECISION = "policy.decision"
POLICY_REASON = "policy.reason"
REDACTION_COUNT = "redaction.count"
LATENCY_MS = "latency_ms"


def configure_tracing(service_name: str = "mcp-policy-gateway") -> bool:
    """Export spans over OTLP/HTTP when an OTLP endpoint is configured in the environment."""
    if not (
        os.environ.get("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
        or os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT")
    ):
        return False
    provider = TracerProvider(resource=Resource.create({"service.name": service_name}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    return True


def get_tracer() -> trace.Tracer:
    return trace.get_tracer(TRACER_NAME)
