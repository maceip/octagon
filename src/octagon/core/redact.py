"""Secret redaction helpers for logs and API responses."""

from __future__ import annotations

import re
from typing import Any

_SECRET_PATTERNS = [
    re.compile(r"(?i)(api[_-]?key|token|authorization|bearer)\s*[:=]\s*([^\s,;]+)"),
    re.compile(r"sk-[A-Za-z0-9]{20,}"),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9\-._~+/]+=*"),
]


def redact_text(text: str) -> str:
    redacted = text
    for pattern in _SECRET_PATTERNS:
        redacted = pattern.sub(lambda m: (m.group(0)[: max(4, len(m.group(0)) // 4)] + "***REDACTED***"), redacted)
    return redacted


def redact_obj(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if any(s in key.lower() for s in ("token", "password", "secret", "api_key", "apikey", "authorization")):
                out[key] = "***REDACTED***"
            else:
                out[key] = redact_obj(item)
        return out
    if isinstance(value, list):
        return [redact_obj(v) for v in value]
    return value
