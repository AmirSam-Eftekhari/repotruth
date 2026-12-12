"""Audit report models. These define the public, versioned JSON schema."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from repotruth import __version__
from repotruth.models.findings import Finding, Severity, Status

SCHEMA_VERSION = "1.0"

#: Statuses that make an audit fail. ``WARNING`` is added in strict mode.
FAILING_STATUSES = frozenset({Status.CONTRADICTED, Status.ERROR})


class ToolInfo(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = "repotruth"
    version: str = __version__


class GitInfo(BaseModel):
    """Repository metadata read directly from ``.git`` (no git executable is run)."""

    model_config = ConfigDict(extra="forbid")

    branch: str | None = None
    commit: str | None = None
    detached: bool = False
    worktree: bool = False


class SkippedEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    reason: str


class ScanStats(BaseModel):
    model_config = ConfigDict(extra="forbid")

    files_indexed: int = 0
    directories_indexed: int = 0
    markdown_documents: int = 0
    manifests_parsed: int = 0
    config_files_parsed: int = 0
    entries_skipped: int = 0
    claims_checked: dict[str, int] = Field(default_factory=dict)


class ScanMetadata(BaseModel):
    model_config = ConfigDict(extra="forbid")

    root: str
    started_at: str
    duration_seconds: float
    platform: str
    python_version: str
    strict: bool
    config_source: str | None = None
    git: GitInfo | None = None
    stats: ScanStats = Field(default_factory=ScanStats)
    skipped: list[SkippedEntry] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)


class RuleOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule_id: str
    name: str
    version: str
    status: Literal["ran", "disabled", "not_applicable", "error"]
    findings: int = 0
    error: str | None = None


class Summary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    total_findings: int
    failing_findings: int
    passed: bool
    by_severity: dict[str, int]
    by_status: dict[str, int]
    by_rule: dict[str, int]
    by_file: dict[str, int]


class AuditReport(BaseModel):
    """Top-level JSON document. ``schema_version`` changes only on breaking changes."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    tool: ToolInfo = Field(default_factory=ToolInfo)
    metadata: ScanMetadata
    summary: Summary
    rules: list[RuleOutcome]
    findings: list[Finding]


def is_failing(finding: Finding, strict: bool) -> bool:
    """Whether ``finding`` should make the audit exit non-zero."""
    if finding.status in FAILING_STATUSES:
        return True
    return strict and finding.status is Status.WARNING


def build_summary(findings: list[Finding], strict: bool) -> Summary:
    """Aggregate findings into a deterministic summary."""
    by_severity = {s.value: 0 for s in Severity}
    by_status = {s.value: 0 for s in Status}
    by_rule: dict[str, int] = {}
    by_file: dict[str, int] = {}
    failing = 0
    for f in findings:
        by_severity[f.severity.value] += 1
        by_status[f.status.value] += 1
        by_rule[f.rule_id] = by_rule.get(f.rule_id, 0) + 1
        by_file[f.file or "(repository)"] = by_file.get(f.file or "(repository)", 0) + 1
        if is_failing(f, strict):
            failing += 1
    return Summary(
        total_findings=len(findings),
        failing_findings=failing,
        passed=failing == 0,
        by_severity=by_severity,
        by_status=by_status,
        by_rule=dict(sorted(by_rule.items())),
        by_file=dict(sorted(by_file.items())),
    )
