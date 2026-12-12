"""RT003: documented Python version versus declared ``requires-python``."""

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import Version

from repotruth.analyzers.context import AuditContext
from repotruth.evidence import observed
from repotruth.models.findings import Confidence, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.parsers.types import PythonRequirement
from repotruth.rules.base import Rule, file_evidence


def minimum_minor(spec: str) -> int | None:
    """Lowest ``3.x`` minor version permitted by ``spec`` (``None`` if undeterminable)."""
    try:
        specifier = SpecifierSet(spec)
    except InvalidSpecifier:
        return None
    for minor in range(0, 41):
        for patch in (0, 99):
            if specifier.contains(Version(f"3.{minor}.{patch}"), prereleases=True):
                return minor
    return None


def declared_python(ctx: AuditContext) -> list[PythonRequirement]:
    """Root-level declared Python constraints (pyproject, setup.cfg, setup.py)."""
    return [m.python_requires for m in ctx.project.manifests if m.python_requires is not None]


class PythonVersionClaim(Rule):
    meta = RuleMeta(
        id="RT003",
        name="python-version-claim",
        group="python_version_consistency",
        description=(
            "A minimum Python version stated in the documentation must match the "
            "requires-python / python_requires declared by the project."
        ),
        severity=Severity.MEDIUM,
        applies_to=("*.md", "pyproject.toml", "setup.cfg", "setup.py"),
        evidence_requirements="The documentation line and the manifest line declaring the constraint.",
        remediation="Align the documented minimum Python version with the declared constraint.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return any(doc.python_claims for doc in ctx.docs)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        declared = declared_python(ctx)
        seen: set[tuple[str, int, str]] = set()
        for doc in ctx.docs:
            for claim in doc.python_claims:
                key = (claim.file, claim.line, claim.minimum)
                if key in seen:
                    continue
                seen.add(key)
                ctx.count("python_version_claims")
                doc_ev = file_evidence(
                    ctx, f"Documentation states Python {claim.minimum}+", claim.file, claim.line
                )
                findings.append(
                    self._compare(
                        ctx, claim.file, claim.line, claim.minimum, declared, doc_ev.excerpt
                    )
                )
        return findings

    def _compare(
        self,
        ctx: AuditContext,
        file: str,
        line: int,
        minimum: str,
        declared: list[PythonRequirement],
        excerpt: str | None,
    ) -> Finding:
        doc_ev = observed(f"Documentation states Python {minimum}+", file, line, excerpt)
        subject = f"python>={minimum}"
        if not declared:
            return self.finding(
                status=Status.UNVERIFIABLE,
                title=f"Cannot verify documented Python {minimum}+ requirement",
                explanation=(
                    "No requires-python or python_requires could be read from the root-level "
                    "pyproject.toml, setup.cfg or setup.py (setup.py is only inspected statically)."
                ),
                expected=f"A declared constraint allowing Python >= {minimum}",
                observed_text="No declared Python constraint found",
                evidence=[doc_ev, observed("Searched pyproject.toml, setup.cfg and setup.py")],
                file=file,
                line=line,
                subject=subject,
                severity=Severity.LOW,
                remediation="Declare requires-python in pyproject.toml.",
            )
        primary = declared[0]
        declared_min = minimum_minor(primary.specifier)
        manifest_ev = file_evidence(
            ctx, f"Declared {primary.source} = '{primary.specifier}'", primary.file, primary.line
        )
        if declared_min is None:
            return self.finding(
                status=Status.UNVERIFIABLE,
                title=f"Cannot interpret declared Python constraint '{primary.specifier}'",
                explanation="The declared specifier is invalid or excludes every Python 3 release.",
                expected=f"A valid specifier allowing Python >= {minimum}",
                observed_text=primary.specifier,
                evidence=[doc_ev, manifest_ev],
                file=file,
                line=line,
                subject=subject,
                severity=Severity.LOW,
            )
        documented_min = int(minimum.split(".")[1])
        if documented_min == declared_min:
            return self.finding(
                status=Status.VERIFIED,
                title=f"Documented Python {minimum}+ matches {primary.source}",
                explanation="The documented minimum equals the lowest version the metadata allows.",
                expected=f"Minimum Python 3.{documented_min}",
                observed_text=f"Minimum Python 3.{declared_min} ({primary.specifier})",
                evidence=[doc_ev, manifest_ev],
                file=file,
                line=line,
                subject=subject,
            )
        if documented_min < declared_min:
            return self.finding(
                status=Status.CONTRADICTED,
                title=f"Docs say Python {minimum}+ but the package requires 3.{declared_min}+",
                explanation=(
                    f"The documentation promises support for Python 3.{documented_min}, but "
                    f"{primary.source} '{primary.specifier}' rejects versions below 3.{declared_min}."
                ),
                expected=f"Minimum Python 3.{documented_min} (documentation)",
                observed_text=f"Minimum Python 3.{declared_min} ({primary.specifier})",
                evidence=[doc_ev, manifest_ev],
                file=file,
                line=line,
                subject=subject,
                remediation=(
                    f"Update the documentation to Python 3.{declared_min}+ or lower the declared "
                    "constraint if the older versions are actually supported."
                ),
            )
        return self.finding(
            status=Status.WARNING,
            title=f"Docs require Python {minimum}+ but metadata allows 3.{declared_min}+",
            explanation=(
                f"The package metadata permits installation on Python 3.{declared_min}, which "
                f"the documentation says is unsupported."
            ),
            expected=f"Declared minimum Python 3.{documented_min}",
            observed_text=f"Declared minimum Python 3.{declared_min} ({primary.specifier})",
            evidence=[doc_ev, manifest_ev],
            file=file,
            line=line,
            subject=subject,
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            remediation=(
                f"Raise the declared constraint to >=3.{documented_min} or relax the documentation."
            ),
        )
