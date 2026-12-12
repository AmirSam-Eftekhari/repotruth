"""Rule base class and helpers shared by built-in rules."""

from abc import ABC, abstractmethod
from collections.abc import Sequence
from typing import ClassVar

from repotruth.analyzers.context import AuditContext
from repotruth.evidence import build_finding, observed
from repotruth.exceptions import RepoTruthError
from repotruth.models.findings import Confidence, EvidenceItem, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.scanner import PathLookup, PathState
from repotruth.security.paths import resolve_reference
from repotruth.utils.text import posix_dirname, split_lines


class Rule(ABC):
    """A modular check. Subclasses define ``meta`` and implement :meth:`check`."""

    meta: ClassVar[RuleMeta]

    def applies(self, ctx: AuditContext) -> bool:
        """Return False when the rule cannot apply (reported as NOT_APPLICABLE)."""
        return True

    @abstractmethod
    def check(self, ctx: AuditContext) -> list[Finding]:
        """Inspect ``ctx`` and return findings. Must not raise for bad repository input."""

    def finding(
        self,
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
        return build_finding(
            self.meta,
            status=status,
            title=title,
            explanation=explanation,
            expected=expected,
            observed_text=observed_text,
            evidence=evidence,
            file=file,
            line=line,
            subject=subject,
            severity=severity,
            confidence=confidence,
            remediation=remediation,
            manual_check=manual_check,
            discriminator=discriminator,
        )


def line_text(ctx: AuditContext, rel: str, line: int | None) -> str | None:
    """The text of ``rel`` at 1-based ``line`` (``None`` if unavailable)."""
    if line is None:
        return None
    try:
        lines = split_lines(ctx.reader.read_text(rel))
    except RepoTruthError:
        return None
    return lines[line - 1] if 0 < line <= len(lines) else None


def candidate_paths(doc_path: str, ref: str) -> list[str]:
    """Repository-relative candidates for ``ref`` written inside ``doc_path``.

    Commands and code spans are usually relative to the repository root, but a
    document in a subdirectory may mean paths relative to itself, so both are
    tried (root first). References that climb above the root are dropped.
    """
    candidates: list[str] = []
    for base in ("", posix_dirname(doc_path)):
        resolved = resolve_reference(base, ref)
        if resolved.rel is not None and resolved.rel not in candidates:
            candidates.append(resolved.rel)
    return candidates


def best_lookup(ctx: AuditContext, candidates: Sequence[str]) -> tuple[PathLookup, str | None]:
    """Combine lookups over several candidates; return (best, matching candidate)."""
    results = [(c, ctx.index.lookup(c)) for c in candidates]
    for cand, res in results:
        if res.exists:
            return res, cand
    for state in (PathState.IGNORED, PathState.EXCLUDED):
        for cand, res in results:
            if res.state is state:
                return res, cand
    variant = next((r.case_variant for _, r in results if r.case_variant), None)
    return PathLookup(PathState.MISSING, case_variant=variant), None


def file_evidence(ctx: AuditContext, note: str, file: str, line: int | None) -> EvidenceItem:
    """Observed evidence pointing at ``file:line`` with the line's text as excerpt."""
    return observed(note, file, line, line_text(ctx, file, line))
