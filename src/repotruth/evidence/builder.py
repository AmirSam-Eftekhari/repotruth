"""Evidence engine: the only place findings are constructed.

Centralising construction guarantees that every finding is redacted, bounded,
carries a deterministic ID and reproduction hint, and passes the
"observed evidence required" validation.
"""

import hashlib
from collections.abc import Sequence

from repotruth.models.findings import (
    Confidence,
    EvidenceItem,
    EvidenceKind,
    Finding,
    Severity,
    Status,
)
from repotruth.models.rules import RuleMeta
from repotruth.security.redact import redact_text
from repotruth.utils.text import truncate

_EXCERPT_LIMIT = 300
_TEXT_LIMIT = 1500


def make_finding_id(
    rule_id: str, file: str | None, line: int | None, subject: str | None, discriminator: str = ""
) -> str:
    """Stable identifier: same inputs always yield the same ID."""
    key = "\x1f".join([rule_id, file or "", str(line or 0), subject or "", discriminator])
    return f"{rule_id}-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:10]}"


def _clean(text: str, limit: int = _TEXT_LIMIT) -> str:
    return truncate(redact_text(text), limit)


def observed(
    note: str, file: str | None = None, line: int | None = None, excerpt: str | None = None
) -> EvidenceItem:
    """Evidence taken directly from repository content."""
    return EvidenceItem(
        kind=EvidenceKind.OBSERVED,
        note=_clean(note),
        file=file,
        line=line,
        excerpt=_clean(excerpt.strip(), _EXCERPT_LIMIT) if excerpt else None,
    )


def inferred(note: str) -> EvidenceItem:
    """An interpretation made by RepoTruth (kept separate from observed facts)."""
    return EvidenceItem(kind=EvidenceKind.INFERRED, note=_clean(note))


def build_finding(
    meta: RuleMeta,
    *,
    status: Status,
    title: str,
    explanation: str,
    expected: str,
    observed_text: str,
    evidence: Sequence[EvidenceItem],
    file: str | None = None,
    line: int | None = None,
    subject: str | None = None,
    severity: Severity | None = None,
    confidence: Confidence = Confidence.HIGH,
    remediation: str | None = None,
    manual_check: str | None = None,
    discriminator: str = "",
) -> Finding:
    """Create a validated :class:`Finding` for ``meta``.

    VERIFIED findings are always INFO severity. All free text is redacted and
    truncated here, so rules cannot accidentally leak secrets.
    """
    effective = Severity.INFO if status is Status.VERIFIED else (severity or meta.severity)
    where = f"{file}:{line}" if file and line else (file or "the repository")
    check = manual_check or f"Open {where} and compare it with the repository contents."
    return Finding(
        id=make_finding_id(meta.id, file, line, subject, discriminator),
        rule_id=meta.id,
        rule_version=meta.version,
        severity=effective,
        status=status,
        title=_clean(title, 200),
        explanation=_clean(explanation),
        file=file,
        line=line,
        subject=_clean(subject, 300) if subject else None,
        expected=_clean(expected),
        observed=_clean(observed_text),
        evidence=list(evidence),
        remediation=_clean(remediation or meta.remediation),
        confidence=confidence,
        reproducibility=_clean(
            f"Run `repotruth audit <path> --only {meta.id}` (rule version {meta.version}). {check}"
        ),
    )
