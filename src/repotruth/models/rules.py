"""Rule metadata shared by the rule engine and the evidence builder."""

from dataclasses import dataclass

from repotruth.models.findings import Severity


@dataclass(frozen=True, slots=True)
class RuleMeta:
    """Static description of a rule (what ``rules show`` prints)."""

    id: str
    name: str
    group: str
    description: str
    severity: Severity
    applies_to: tuple[str, ...]
    evidence_requirements: str
    remediation: str
    version: str
    execution: str = "static"
