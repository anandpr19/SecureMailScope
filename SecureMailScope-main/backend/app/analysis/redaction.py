"""Redaction and sanitisation of packet-derived text.

Two separate jobs:

``redact_line``   removes credential material before anything is stored, so
                  secrets never reach the database, the API or a report.
``sanitize_text`` strips control characters and bounds length so hostile
                  packet bytes cannot corrupt a terminal, log or document.

Both are applied at capture-parse time, i.e. before persistence - not at
render time - so a stored artefact is safe by construction.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"
MAX_STORED_TEXT = 512

_CREDENTIAL_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^(\s*AUTH\s+[A-Z0-9-]+)\s+\S.*$", re.IGNORECASE), r"\1 " + REDACTED),
    (re.compile(r"^(\s*PASS)\s+\S.*$", re.IGNORECASE), r"\1 " + REDACTED),
    (re.compile(r"^(\s*USER)\s+\S.*$", re.IGNORECASE), r"\1 " + REDACTED),
    (re.compile(r"^(\s*APOP)\s+\S.*$", re.IGNORECASE), r"\1 " + REDACTED),
    (
        re.compile(r"^(\s*\S+\s+LOGIN)\s+\S.*$", re.IGNORECASE),
        r"\1 " + REDACTED,
    ),
    (
        re.compile(r"^(\s*\S+\s+AUTHENTICATE\s+[A-Z0-9-]+)\s+\S.*$", re.IGNORECASE),
        r"\1 " + REDACTED,
    ),
)

_BASE64_LINE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def sanitize_text(value: str | bytes | None, *, limit: int = MAX_STORED_TEXT) -> str | None:
    """Make packet-derived text safe to store, log and render."""
    if value is None:
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="replace")
    value = value.replace("\r", "").replace("\n", " ")
    value = _CONTROL_CHARS.sub("�", value)
    value = value.strip()
    if len(value) > limit:
        value = value[: limit - 3] + "..."
    return value


def redact_line(line: str, *, in_sasl_exchange: bool = False) -> tuple[str, bool]:
    """Return ``(redacted_line, was_redacted)``."""
    for pattern, replacement in _CREDENTIAL_PATTERNS:
        if pattern.match(line):
            return pattern.sub(replacement, line), True
    stripped = line.strip()
    if in_sasl_exchange and stripped and _BASE64_LINE.match(stripped):
        return REDACTED, True
    return line, False


def redact_and_sanitize(line: str, *, in_sasl_exchange: bool = False) -> tuple[str, bool]:
    redacted, was_redacted = redact_line(line, in_sasl_exchange=in_sasl_exchange)
    return sanitize_text(redacted) or "", was_redacted
