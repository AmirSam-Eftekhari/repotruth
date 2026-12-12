"""Secret redaction applied to every piece of repository text that reaches a report."""

import re
from re import Match

REDACTED = "[REDACTED]"

_SIMPLE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)",
        re.DOTALL,
    ),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    # credentials embedded in URLs: scheme://user:password@host
    re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
)

_KEY_VALUE = re.compile(
    r"""(?ix)
    (?P<key>[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key
        |private[_-]?key|credential)[A-Za-z0-9_.-]*)
    (?P<q1>["']?)
    (?P<sep>\s*[:=]\s*)
    (?P<q2>["']?)
    (?P<val>[^\s'",;]{4,})
    """
)


def _kv_repl(match: Match[str]) -> str:
    return f"{match['key']}{match['q1']}{match['sep']}{match['q2']}{REDACTED}"


def redact_text(text: str) -> str:
    """Replace likely secrets in ``text`` with ``[REDACTED]`` (idempotent)."""
    for pattern in _SIMPLE_PATTERNS:
        text = pattern.sub(REDACTED, text)
    return _KEY_VALUE.sub(_kv_repl, text)
