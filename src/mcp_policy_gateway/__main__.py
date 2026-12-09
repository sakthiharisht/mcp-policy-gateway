"""Run the gateway: ``python -m mcp_policy_gateway`` (configured via GATEWAY_* env vars)."""

from __future__ import annotations

import logging

import uvicorn

from mcp_policy_gateway.config import Settings
from mcp_policy_gateway.observability import configure_tracing
from mcp_policy_gateway.server import create_app


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    settings = Settings()  # type: ignore[call-arg]  # required fields come from the environment
    if configure_tracing():
        logging.getLogger(__name__).info("exporting traces over OTLP")
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
