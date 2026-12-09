"""PII and secret detection with deterministic, keyed pseudonymisation.

Matches are replaced by ``[REDACTED:<KIND>:<hmac8>]``. The token is stable for a given
value and key, so an agent can still tell that two records share an email without ever
seeing it. Detectors run in priority order over the output of the previous one; tokens
contain nothing any detector matches, so redaction is idempotent.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from functools import partial
from typing import Any

MIN_KEY_BYTES = 32
_TOKEN_PREFIX = "[REDACTED:"


class Category(StrEnum):
    PII = "pii"
    SECRET = "secret"


@dataclass(frozen=True, slots=True)
class Finding:
    kind: str
    category: Category
    token: str


@dataclass(frozen=True, slots=True)
class RedactionResult:
    value: Any
    findings: tuple[Finding, ...]

    @property
    def count(self) -> int:
        return len(self.findings)

    @property
    def has_secrets(self) -> bool:
        return any(f.category is Category.SECRET for f in self.findings)


def _luhn_ok(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    if not 13 <= len(digits) <= 19:  # noqa: PLR2004 - card number lengths
        return False
    total = 0
    for i, digit in enumerate(reversed(digits)):
        doubled = digit * 2 if i % 2 else digit
        total += doubled - 9 if doubled > 9 else doubled  # noqa: PLR2004
    return total % 10 == 0


def _looks_random(candidate: str) -> bool:
    classes = sum(
        any(test(c) for c in candidate) for test in (str.islower, str.isupper, str.isdigit)
    )
    counts = Counter(candidate).values()
    entropy = -sum(n / len(candidate) * math.log2(n / len(candidate)) for n in counts)
    return classes == 3 and entropy >= 4.0  # noqa: PLR2004 - bits per character


@dataclass(frozen=True, slots=True)
class _Detector:
    kind: str
    category: Category
    pattern: re.Pattern[str]
    accept: Callable[[str], bool] | None = None
    value_group: int = 0  # replace only this group (keeps labels such as "password:")


_SECRET_WORDS = r"api[_-]?key|access[_-]?key|client[_-]?secret|secret|token|password|passwd|pwd"
_NOT_A_TOKEN = r"(?!\[REDACTED:)"

DETECTORS: tuple[_Detector, ...] = (
    _Detector(
        "PRIVATE_KEY",
        Category.SECRET,
        re.compile(
            r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z]+ )*PRIVATE KEY-----"
        ),
    ),
    _Detector("JWT", Category.SECRET, re.compile(r"\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]*")),
    _Detector(
        "API_KEY",
        Category.SECRET,
        re.compile(
            r"\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}"
            r"|gh[pousr]_[A-Za-z0-9]{36,255}"
            r"|github_pat_[A-Za-z0-9_]{22,255}"
            r"|xox[abposr]-[A-Za-z0-9-]{10,}"
            r"|[rsp]k_(?:live|test)_[A-Za-z0-9]{16,}"
            r"|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"
            r"|AIza[0-9A-Za-z_-]{35})\b"
        ),
    ),
    _Detector(
        "SECRET_ASSIGNMENT",
        Category.SECRET,
        re.compile(
            rf"(?i)(?<!\[REDACTED:)\b(?:{_SECRET_WORDS})[\"']?\s*[:=]\s*[\"']?{_NOT_A_TOKEN}([^\s\"',;]{{6,}})"
        ),
        value_group=1,
    ),
    _Detector(
        "SECRET_ASSIGNMENT",
        Category.SECRET,
        re.compile(rf"(?i)\bbearer\s+{_NOT_A_TOKEN}([^\s\"',;]{{12,}})"),
        value_group=1,
    ),
    _Detector(
        "CREDIT_CARD", Category.PII, re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), _luhn_ok
    ),
    _Detector(
        "EMAIL",
        Category.PII,
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
    ),
    _Detector(
        "PHONE",
        Category.PII,
        re.compile(
            r"(?<![\w+])(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])\d{3}[\s.-]\d{4}(?!\w)"
            r"|(?<![\w+])\+\d{1,3}(?:[\s.-]?\d){7,13}(?!\w)"
        ),
    ),
    _Detector(
        "HIGH_ENTROPY",
        Category.SECRET,
        re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/=_-]{24,}(?![A-Za-z0-9+/=_-])"),
        _looks_random,
    ),
)


class Redactor:
    def __init__(self, key: bytes) -> None:
        if len(key) < MIN_KEY_BYTES:
            raise ValueError(f"redaction key must be at least {MIN_KEY_BYTES} bytes")
        self._key = key

    def redact(self, value: Any) -> RedactionResult:  # noqa: ANN401 - any JSON value
        findings: list[Finding] = []
        return RedactionResult(self._walk(value, findings), tuple(findings))

    def _walk(self, value: Any, findings: list[Finding]) -> Any:  # noqa: ANN401
        if isinstance(value, str):
            return self._redact_text(value, findings)
        if isinstance(value, dict):
            return {k: self._walk(v, findings) for k, v in value.items()}
        if isinstance(value, list | tuple):
            return [self._walk(v, findings) for v in value]
        if isinstance(value, int) and not isinstance(value, bool):
            # Card and phone numbers sometimes arrive as integers.
            text = str(value)
            redacted = self._redact_text(text, findings)
            return value if redacted == text else redacted
        return value

    def _redact_text(self, text: str, findings: list[Finding]) -> str:
        for detector in DETECTORS:
            text = detector.pattern.sub(
                partial(self._replace, detector=detector, findings=findings), text
            )
        return text

    def _replace(self, match: re.Match[str], detector: _Detector, findings: list[Finding]) -> str:
        secret = match.group(detector.value_group)
        if secret.startswith(_TOKEN_PREFIX) or (detector.accept and not detector.accept(secret)):
            return match.group(0)
        digest = hmac.new(self._key, f"{detector.kind}:{secret}".encode(), hashlib.sha256)
        token = f"{_TOKEN_PREFIX}{detector.kind}:{digest.hexdigest()[:8]}]"
        findings.append(Finding(detector.kind, detector.category, token))
        start, end = match.span(detector.value_group)
        offset = match.start()
        whole = match.group(0)
        return whole[: start - offset] + token + whole[end - offset :]
