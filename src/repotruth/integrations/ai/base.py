"""Provider abstraction for optional AI-assisted explanations.

The core audit never imports or depends on this package. Providers may only
*annotate* findings; :func:`annotate_report` guarantees that deterministic
fields are untouched and that every annotation is labelled "AI-assisted".
"""

from abc import ABC, abstractmethod
from collections.abc import Callable

from repotruth.exceptions import ProviderError
from repotruth.models.findings import AIAnnotation, Finding
from repotruth.models.report import AuditReport

AI_LABEL = "AI-assisted"


class AIProvider(ABC):
    """An LLM backend. Implementations must not execute commands or edit files."""

    name: str
    model: str | None = None

    @abstractmethod
    def explain(self, finding: Finding) -> str:
        """Return a plain-text explanation of ``finding``.

        The finding is read-only. Implementations must only restate or explain the
        evidence it contains and must not claim any command was run.
        """


def annotate_report(
    report: AuditReport,
    provider: AIProvider,
    *,
    on_error: Callable[[Finding, ProviderError], None] | None = None,
) -> AuditReport:
    """Return a copy of ``report`` with AI notes attached to each finding.

    Provider failures are reported through ``on_error`` and leave the finding
    unannotated; they never change the deterministic result.
    """
    annotated: list[Finding] = []
    for finding in report.findings:
        try:
            text = provider.explain(finding.model_copy(deep=True))
        except ProviderError as exc:
            if on_error is not None:
                on_error(finding, exc)
            annotated.append(finding)
            continue
        note = AIAnnotation(label=AI_LABEL, provider=provider.name, model=provider.model, text=text)
        annotated.append(finding.model_copy(update={"ai_notes": [*finding.ai_notes, note]}))
    return report.model_copy(update={"findings": annotated})
