"""Runtime settings, read from ``GATEWAY_*`` environment variables (or a ``.env`` file)."""

from __future__ import annotations

from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

MIN_REDACTION_KEY_CHARS = 32


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GATEWAY_", env_file=".env", extra="ignore")

    # Required on purpose: a gateway must never start with an implicit (demo) policy.
    policy_path: Path
    # Upstream MCP servers (Streamable HTTP), e.g. {"crm": "http://crm:8001/mcp"}.
    upstreams: dict[str, str] = Field(min_length=1)

    # Shared state for budgets and the kill switch: redis://... in production, or memory://
    # for a single replica. Required, because per-process state behind several replicas
    # would let a killed session keep running on the other replicas.
    redis_url: SecretStr

    database_url: str = "sqlite+aiosqlite:///./gateway.db"
    # HMAC key for redaction tokens; a random per-process key is used when unset.
    redaction_key: SecretStr | None = Field(default=None, min_length=MIN_REDACTION_KEY_CHARS)
    upstream_timeout_seconds: float = Field(default=30.0, gt=0)

    host: str = "127.0.0.1"
    port: int = 8080
    # Host headers accepted on /mcp (DNS-rebinding protection).
    allowed_hosts: list[str] = ["127.0.0.1:*", "localhost:*"]
    # The demo keys in .env.example are public; a policy using them only starts with this set.
    allow_demo_keys: bool = False
