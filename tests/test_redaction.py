from __future__ import annotations

import re

import pytest

from mcp_policy_gateway.redaction import Category, Redactor

# Fixture secrets are assembled at runtime so repository secret scanners stay quiet.
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    ".eyJzdWIiOiJkZW1vIiwidGVuYW50IjoiYWNtZSJ9"
    ".c2lnbmF0dXJlLW5vdC1yZWFs"
)
LLM_KEY = "sk-" + "proj-" + "Q7v2Lm9Xr4Tz8Kp1Wn6Bc3Hd5Fg0Js2Ya"
PRIVATE_KEY = (
    "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAx\n-----END RSA " + "PRIVATE KEY-----"
)
HIGH_ENTROPY = "Zx9Qw3Lm8Rt2Vb7Np4Ks6Hj1Gd5Fc0Ya"
TOKEN_RE = re.compile(r"\[REDACTED:[A-Z_]+:[0-9a-f]{8}\]")


@pytest.fixture
def redactor() -> Redactor:
    return Redactor(b"k" * 32)


def kinds(redactor: Redactor, text: str) -> list[str]:
    return [f.kind for f in redactor.redact(text).findings]


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("contact jane.doe+billing@example.com today", "EMAIL"),
        ("call (555) 010-2030", "PHONE"),
        ("call +1 555-010-2030", "PHONE"),
        ("call 555.010.2030", "PHONE"),
        ("call +15550102030", "PHONE"),
        ("uk mobile +44 7911 123456", "PHONE"),
        ("card 4111 1111 1111 1111 on file", "CREDIT_CARD"),
        ("card 5555-5555-5555-4444", "CREDIT_CARD"),
        (f"aws {AWS_KEY}", "API_KEY"),
        (f"key={LLM_KEY}", "API_KEY"),
        (f"Authorization: Bearer {JWT}", "JWT"),
        (PRIVATE_KEY, "PRIVATE_KEY"),
        ("db password: hunter2-hunter2", "SECRET_ASSIGNMENT"),
        (f"opaque {HIGH_ENTROPY} value", "HIGH_ENTROPY"),
    ],
)
def test_detects_and_masks(redactor: Redactor, text: str, kind: str) -> None:
    result = redactor.redact(text)
    assert kind in [f.kind for f in result.findings]
    assert TOKEN_RE.search(result.value)


@pytest.mark.parametrize(
    "text",
    [
        "ticket acme-T1001 for customer acme-C001",
        "order 12345 shipped 2026-12-09T10:15:00Z",
        "request id 123e4567-e89b-12d3-a456-426614174000",
        "sha256 9b0b9001683117cccf4e65fff850a57abf3378dfc6562fabefded41f84558840",
        "server 192.168.100.200 responded",
        "customer-relationship-management-platform",
        "Refund of $1,234.56 approved",
        "the token is expired",
        "card 4111 1111 1111 1112 fails luhn",
    ],
)
def test_benign_text_is_untouched(redactor: Redactor, text: str) -> None:
    result = redactor.redact(text)
    assert result.value == text
    assert result.count == 0


def test_secret_assignment_keeps_the_label(redactor: Redactor) -> None:
    value = redactor.redact("password: hunter2-hunter2").value
    assert value.startswith("password: [REDACTED:SECRET_ASSIGNMENT:")
    assert "hunter2" not in value


def test_categories(redactor: Redactor) -> None:
    pii = redactor.redact("jane@example.com")
    secret = redactor.redact(AWS_KEY)
    assert pii.findings[0].category is Category.PII
    assert not pii.has_secrets
    assert secret.findings[0].category is Category.SECRET
    assert secret.has_secrets


def test_tokens_are_deterministic_and_value_specific(redactor: Redactor) -> None:
    a1 = redactor.redact("a@example.com").value
    a2 = redactor.redact("a@example.com").value
    b = redactor.redact("b@example.com").value
    assert a1 == a2
    assert a1 != b


def test_tokens_depend_on_the_key() -> None:
    one = Redactor(b"1" * 32).redact("a@example.com").value
    two = Redactor(b"2" * 32).redact("a@example.com").value
    assert one != two


def test_redaction_is_idempotent(redactor: Redactor) -> None:
    text = f"jane@example.com (555) 010-2030 {AWS_KEY} {JWT} 4111 1111 1111 1111 {HIGH_ENTROPY}"
    once = redactor.redact(text)
    twice = redactor.redact(once.value)
    assert twice.value == once.value
    assert twice.count == 0
    assert once.count == 6


def test_deep_structures(redactor: Redactor) -> None:
    payload = {
        "customer": {"email": "jane@example.com", "tags": ["vip", "ops@example.org"]},
        "card_number": 4111111111111111,
        "active": True,
        "balance": 12.5,
        "notes": None,
    }
    result = redactor.redact(payload)
    assert result.count == 3
    assert result.value["customer"]["tags"][0] == "vip"
    assert TOKEN_RE.fullmatch(result.value["customer"]["tags"][1])
    assert TOKEN_RE.fullmatch(result.value["card_number"])
    assert result.value["active"] is True
    assert result.value["balance"] == 12.5
    assert result.value["notes"] is None
    assert payload["customer"]["email"] == "jane@example.com", "input must not be mutated"


def test_small_integers_are_untouched(redactor: Redactor) -> None:
    assert redactor.redact({"amount": 500}).value == {"amount": 500}


def test_rejects_short_keys() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        Redactor(b"short")
