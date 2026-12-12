"""Dependency-declaration rules: RT005, RT012, RT013."""

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from repotruth.analyzers.commands import parse_pip_install
from repotruth.analyzers.context import AuditContext
from repotruth.evidence import observed
from repotruth.models.findings import Confidence, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.parsers.types import DeclaredRequirement
from repotruth.rules.base import Rule, file_evidence
from repotruth.rules.python_version import minimum_minor


def exact_pin(spec: SpecifierSet) -> Version | None:
    """The version of a lone ``==X`` (non-wildcard) specifier, else ``None``."""
    specs = list(spec)
    if len(specs) != 1 or specs[0].operator not in ("==", "===") or specs[0].version.endswith("*"):
        return None
    try:
        return Version(specs[0].version)
    except InvalidVersion:
        return None


class InvalidRequirementDeclaration(Rule):
    meta = RuleMeta(
        id="RT005",
        name="invalid-requirement",
        group="dependency_consistency",
        description="Every declared requirement must be a valid PEP 508 requirement string.",
        severity=Severity.HIGH,
        applies_to=("requirements*.txt", "pyproject.toml", "setup.cfg", "setup.py"),
        evidence_requirements="The manifest line holding the invalid declaration.",
        remediation="Correct the requirement string to valid PEP 508 syntax.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return ctx.project.manifest_count > 0

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        deps = ctx.project.declared_dependencies()
        ctx.count("declared_requirements", len(deps))
        for dep in deps:
            if dep.error is None:
                continue
            findings.append(
                self.finding(
                    status=Status.ERROR,
                    title=f"Invalid requirement '{dep.raw}'",
                    explanation=f"pip and build tools will reject this declaration: {dep.error}",
                    expected="A valid PEP 508 requirement",
                    observed_text=dep.raw,
                    evidence=[
                        file_evidence(ctx, "Invalid requirement declaration", dep.file, dep.line)
                    ],
                    file=dep.file,
                    line=dep.line,
                    subject=dep.raw,
                )
            )
        for req_file in ctx.project.requirements:
            for entry in req_file.entries:
                if entry.error is not None and entry.kind != "requirement":
                    findings.append(
                        self.finding(
                            status=Status.ERROR,
                            title=f"Invalid option '{entry.raw}'",
                            explanation=entry.error,
                            expected="A valid requirements-file option",
                            observed_text=entry.raw,
                            evidence=[
                                observed("Invalid option", req_file.path, entry.line, entry.raw)
                            ],
                            file=req_file.path,
                            line=entry.line,
                            subject=entry.raw,
                        )
                    )
        return findings


class DocumentedVersionPin(Rule):
    meta = RuleMeta(
        id="RT012",
        name="documented-version-pin",
        group="dependency_consistency",
        description=(
            "Package versions pinned in documented 'pip install' commands must agree with "
            "the declared dependency constraints and with each other."
        ),
        severity=Severity.HIGH,
        applies_to=("*.md", "requirements*.txt", "pyproject.toml", "setup.cfg", "setup.py"),
        evidence_requirements="The documented command and the manifest declaration compared with it.",
        remediation="Update the documented version or the declared constraint so they agree.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return any(
            (p := parse_pip_install(list(c.argv))) is not None and p.targets
            for d in ctx.docs
            for c in d.commands
        )

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        declared: dict[str, list[DeclaredRequirement]] = {}
        for dep in ctx.project.declared_dependencies():
            if dep.requirement is not None and dep.group != "build":
                declared.setdefault(canonicalize_name(dep.requirement.name), []).append(dep)
        documented_pins: dict[str, tuple[Version, str, int]] = {}
        for doc in ctx.docs:
            for cmd in doc.commands:
                pip = parse_pip_install(list(cmd.argv))
                if pip is None:
                    continue
                for target in pip.targets:
                    try:
                        req = Requirement(target)
                    except InvalidRequirement:
                        continue
                    if req.url or not str(req.specifier):
                        continue
                    ctx.count("documented_pins")
                    name = canonicalize_name(req.name)
                    findings.extend(
                        self._against_manifests(
                            ctx, cmd.file, cmd.line, cmd.raw, req, declared.get(name, [])
                        )
                    )
                    pin = exact_pin(req.specifier)
                    if pin is not None:
                        previous = documented_pins.get(name)
                        if previous is None:
                            documented_pins[name] = (pin, cmd.file, cmd.line)
                        elif previous[0] != pin:
                            findings.append(
                                self._docs_conflict(
                                    ctx, req.name, previous, (pin, cmd.file, cmd.line)
                                )
                            )
        return findings

    def _against_manifests(
        self,
        ctx: AuditContext,
        file: str,
        line: int,
        raw: str,
        req: Requirement,
        deps: list[DeclaredRequirement],
    ) -> list[Finding]:
        doc_ev = observed("Documented install command", file, line, raw)
        doc_pin = exact_pin(req.specifier)
        compared = False
        for dep in deps:
            declared_req = dep.requirement
            if declared_req is None or declared_req.marker is not None:
                continue
            decl_spec = declared_req.specifier
            decl_pin = exact_pin(decl_spec)
            conflict: str | None = None
            if doc_pin is not None and str(decl_spec):
                compared = True
                if not decl_spec.contains(doc_pin, prereleases=True):
                    conflict = f"documented {doc_pin} is outside declared '{decl_spec}'"
            elif decl_pin is not None:
                compared = True
                if not req.specifier.contains(decl_pin, prereleases=True):
                    conflict = f"declared pin {decl_pin} is outside documented '{req.specifier}'"
            if conflict:
                return [
                    self.finding(
                        status=Status.CONTRADICTED,
                        title=f"Documented version of '{req.name}' conflicts with {dep.file}",
                        explanation=f"Following the documentation installs a version the manifest excludes: {conflict}.",
                        expected=f"Documented '{req.specifier}' compatible with declared '{decl_spec}'",
                        observed_text=conflict,
                        evidence=[
                            doc_ev,
                            file_evidence(ctx, "Declared dependency", dep.file, dep.line),
                        ],
                        file=file,
                        line=line,
                        subject=req.name,
                        discriminator=f"{dep.file}:{dep.line}",
                    )
                ]
        if compared:
            return [
                self.finding(
                    status=Status.VERIFIED,
                    title=f"Documented version of '{req.name}' agrees with the manifests",
                    explanation="The documented specifier is compatible with every declaration compared.",
                    expected="Compatible specifiers",
                    observed_text="No conflict found",
                    evidence=[doc_ev],
                    file=file,
                    line=line,
                    subject=req.name,
                )
            ]
        return []

    def _docs_conflict(
        self,
        ctx: AuditContext,
        name: str,
        first: tuple[Version, str, int],
        second: tuple[Version, str, int],
    ) -> Finding:
        return self.finding(
            status=Status.CONTRADICTED,
            title=f"Documentation pins '{name}' to different versions",
            explanation=f"'{name}' is pinned to {first[0]} and to {second[0]} in different commands.",
            expected="One documented version",
            observed_text=f"{first[0]} vs {second[0]}",
            evidence=[
                file_evidence(ctx, f"First pin ({first[0]})", first[1], first[2]),
                file_evidence(ctx, f"Conflicting pin ({second[0]})", second[1], second[2]),
            ],
            file=second[1],
            line=second[2],
            subject=name,
            confidence=Confidence.MEDIUM,
            discriminator=f"{first[1]}:{first[2]}",
        )


class ManifestConstraintConflict(Rule):
    meta = RuleMeta(
        id="RT013",
        name="manifest-constraint-conflict",
        group="dependency_consistency",
        description=(
            "Version constraints for the same package, and Python-version constraints, must "
            "not contradict each other across manifests or classifiers."
        ),
        severity=Severity.HIGH,
        applies_to=("requirements*.txt", "pyproject.toml", "setup.cfg", "setup.py"),
        evidence_requirements="Both conflicting manifest lines.",
        remediation="Make the constraints agree, ideally by declaring each dependency once.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return ctx.project.manifest_count > 1 or any(m.classifiers for m in ctx.project.manifests)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings = self._dependency_conflicts(ctx)
        findings.extend(self._python_conflicts(ctx))
        return findings

    def _dependency_conflicts(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        by_name: dict[str, list[DeclaredRequirement]] = {}
        for dep in ctx.project.declared_dependencies():
            req = dep.requirement
            if req is None or req.marker is not None or req.url or dep.group == "build":
                continue
            by_name.setdefault(canonicalize_name(req.name), []).append(dep)
        reported: set[tuple[str, str, int | None, str, int | None]] = set()
        for name, deps in sorted(by_name.items()):
            for i, a in enumerate(deps):
                for b in deps[i + 1 :]:
                    if a.requirement is None or b.requirement is None:
                        continue
                    if (a.file, a.line) == (b.file, b.line):
                        continue
                    pin_a, pin_b = (
                        exact_pin(a.requirement.specifier),
                        exact_pin(b.requirement.specifier),
                    )
                    bad = (
                        pin_a is not None
                        and str(b.requirement.specifier)
                        and not b.requirement.specifier.contains(pin_a, prereleases=True)
                    ) or (
                        pin_b is not None
                        and str(a.requirement.specifier)
                        and not a.requirement.specifier.contains(pin_b, prereleases=True)
                    )
                    key = (name, a.file, a.line, b.file, b.line)
                    if not bad or key in reported:
                        continue
                    reported.add(key)
                    ctx.count("constraint_conflicts")
                    findings.append(
                        self.finding(
                            status=Status.CONTRADICTED,
                            title=f"Conflicting constraints for '{name}'",
                            explanation=(
                                f"'{a.requirement.specifier}' in {a.file} and "
                                f"'{b.requirement.specifier}' in {b.file} cannot both be satisfied."
                            ),
                            expected="Compatible constraints",
                            observed_text=f"{a.requirement.specifier} vs {b.requirement.specifier}",
                            evidence=[
                                file_evidence(ctx, "First declaration", a.file, a.line),
                                file_evidence(ctx, "Conflicting declaration", b.file, b.line),
                            ],
                            file=b.file,
                            line=b.line,
                            subject=name,
                            discriminator=f"{a.file}:{a.line}",
                        )
                    )
        return findings

    def _python_conflicts(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        declared = [m.python_requires for m in ctx.project.manifests if m.python_requires]
        for other in declared[1:]:
            first = declared[0]
            a, b = minimum_minor(first.specifier), minimum_minor(other.specifier)
            if a is not None and b is not None and a != b:
                findings.append(
                    self.finding(
                        status=Status.CONTRADICTED,
                        title="Python constraints differ between manifests",
                        explanation=(
                            f"{first.file} allows Python 3.{a}+ but {other.file} allows 3.{b}+."
                        ),
                        expected="One consistent Python constraint",
                        observed_text=f"{first.specifier} vs {other.specifier}",
                        evidence=[
                            file_evidence(ctx, "First constraint", first.file, first.line),
                            file_evidence(ctx, "Conflicting constraint", other.file, other.line),
                        ],
                        file=other.file,
                        line=other.line,
                        subject="python_requires",
                    )
                )
        if declared:
            primary = declared[0]
            try:
                spec = SpecifierSet(primary.specifier)
            except Exception:
                return findings
            for manifest in ctx.project.manifests:
                for classifier in manifest.classifiers:
                    prefix = "Programming Language :: Python :: 3."
                    if not classifier.startswith(prefix):
                        continue
                    minor = classifier[len(prefix) :]
                    if not minor.isdigit():
                        continue
                    if not any(
                        spec.contains(Version(f"3.{minor}.{p}"), prereleases=True) for p in (0, 99)
                    ):
                        line = None
                        findings.append(
                            self.finding(
                                status=Status.WARNING,
                                title=f"Classifier for Python 3.{minor} contradicts requires-python",
                                explanation=(
                                    f"The classifier advertises Python 3.{minor}, which "
                                    f"'{primary.specifier}' does not allow."
                                ),
                                expected=f"Python 3.{minor} allowed by '{primary.specifier}'",
                                observed_text="Version excluded",
                                evidence=[
                                    observed(f"Classifier '{classifier}'", manifest.path, line),
                                    file_evidence(
                                        ctx, "Declared constraint", primary.file, primary.line
                                    ),
                                ],
                                file=manifest.path,
                                subject=classifier,
                                severity=Severity.LOW,
                            )
                        )
        return findings
