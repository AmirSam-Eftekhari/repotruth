"""Rule registry and runner."""

from collections.abc import Collection
from fnmatch import fnmatchcase

from repotruth.analyzers.context import AuditContext
from repotruth.exceptions import ConfigError
from repotruth.models.findings import Finding, Severity, Status
from repotruth.models.report import RuleOutcome
from repotruth.rules.base import Rule
from repotruth.rules.commands import (
    CliCommandConsistency,
    ObsoleteReference,
    TestCommandConsistency,
)
from repotruth.rules.configuration import DocumentedConfigKey, UnanalyzableFile
from repotruth.rules.install import (
    InstallCommandTarget,
    MissingDependencyManifest,
    UnavailableLocalDependency,
)
from repotruth.rules.links import BrokenInternalLink
from repotruth.rules.metadata import ProjectMetadataReference
from repotruth.rules.paths import MissingReferencedPath
from repotruth.rules.python_version import PythonVersionClaim
from repotruth.rules.requirements import (
    DocumentedVersionPin,
    InvalidRequirementDeclaration,
    ManifestConstraintConflict,
)

_RULE_CLASSES: tuple[type[Rule], ...] = (
    BrokenInternalLink,
    MissingReferencedPath,
    PythonVersionClaim,
    InstallCommandTarget,
    InvalidRequirementDeclaration,
    MissingDependencyManifest,
    UnavailableLocalDependency,
    UnanalyzableFile,
    DocumentedConfigKey,
    TestCommandConsistency,
    CliCommandConsistency,
    DocumentedVersionPin,
    ManifestConstraintConflict,
    ProjectMetadataReference,
    ObsoleteReference,
)


def all_rules() -> list[Rule]:
    """Every built-in static rule, ordered by ID."""
    return sorted((cls() for cls in _RULE_CLASSES), key=lambda r: r.meta.id)


def get_rule(rule_id: str) -> Rule | None:
    return next((r for r in all_rules() if r.meta.id == rule_id.upper()), None)


def validate_rule_ids(ids: Collection[str], known: Collection[str]) -> None:
    unknown = sorted(set(ids) - set(known))
    if unknown:
        raise ConfigError(f"unknown rule id(s): {', '.join(unknown)}")


def _apply_overrides(ctx: AuditContext, rule: Rule, findings: list[Finding]) -> list[Finding]:
    override = ctx.config.rules.overrides.get(rule.meta.id)
    if override is None:
        return findings
    out: list[Finding] = []
    for f in findings:
        if f.file and any(fnmatchcase(f.file, p) for p in override.ignore_paths):
            continue
        if f.subject and any(fnmatchcase(f.subject, p) for p in override.ignore_subjects):
            continue
        if override.severity is not None and f.status is not Status.VERIFIED:
            f = f.model_copy(update={"severity": Severity(override.severity)})
        out.append(f)
    return out


def run_rules(
    ctx: AuditContext, only: Collection[str] = (), skip: Collection[str] = ()
) -> tuple[list[Finding], list[RuleOutcome]]:
    """Run enabled rules. A crashing rule is reported as an ``error`` outcome, never hidden."""
    rules = all_rules()
    validate_rule_ids([*only, *skip], [r.meta.id for r in rules])
    findings: list[Finding] = []
    outcomes: list[RuleOutcome] = []
    for rule in rules:
        meta = rule.meta
        base = {"rule_id": meta.id, "name": meta.name, "version": meta.version}
        enabled = ctx.config.rules.is_enabled(meta.id, meta.group)
        if (only and meta.id not in only) or meta.id in skip or (not only and not enabled):
            outcomes.append(RuleOutcome(status="disabled", **base))
            continue
        if not rule.applies(ctx):
            outcomes.append(RuleOutcome(status="not_applicable", **base))
            continue
        try:
            produced = _apply_overrides(ctx, rule, rule.check(ctx))
        except Exception as exc:
            outcomes.append(
                RuleOutcome(status="error", error=f"{type(exc).__name__}: {exc}", **base)
            )
            continue
        findings.extend(produced)
        outcomes.append(RuleOutcome(status="ran", findings=len(produced), **base))

    seen: dict[str, int] = {}
    unique: list[Finding] = []
    for f in sorted(findings, key=lambda x: x.sort_key):
        n = seen.get(f.id, 0)
        seen[f.id] = n + 1
        unique.append(f if n == 0 else f.model_copy(update={"id": f"{f.id}-{n + 1}"}))
    return unique, outcomes
