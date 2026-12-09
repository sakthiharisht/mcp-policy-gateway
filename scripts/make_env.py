"""Print a .env with fresh random secrets for `docker compose` (used by `make .env`)."""

import secrets


def token(prefix: str) -> str:
    # The prefix guarantees the digit + lowercase letter that Phoenix requires.
    return prefix + secrets.token_hex(24)


print(f"POSTGRES_PASSWORD={secrets.token_urlsafe(24)}")
print(f"REDIS_PASSWORD={secrets.token_urlsafe(24)}")
print(f"GATEWAY_REDACTION_KEY={secrets.token_urlsafe(32)}")
print(f"PHOENIX_SECRET={token('phx1')}")
print(f"PHOENIX_ADMIN_SECRET={token('adm1')}")
print(f"PHOENIX_ADMIN_PASSWORD={secrets.token_urlsafe(18)}")
