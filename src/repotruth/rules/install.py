"""Installation-related rules: RT004, RT006, RT007."""

from packaging.utils import canonicalize_name

from repotruth.analyzers.commands import parse_pip_install, split_extras
from repotruth.analyzers.context import AuditContext
from repotruth.evidence import inferred, observed
from repotruth.models.findings import Confidence, EvidenceItem, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.rules.base import Rule, best_lookup, candidate_paths, file_evidence
from repotruth.scanner import PathState
from repotruth.security.paths import resolve_reference
from repotruth.utils.text import posix_dirname, posix_join

_PACKAGING_FILES = ("pyproject.toml", "setup.py", "setup.cfg")
_UNCHECKABLE = ("$", "*", "<", ">", "{", "}", "%", "://")


def _skippable(target: str) -> bool:
    return any(token in target for token in _UNCHECKABLE) or not target


class InstallCommandTarget(Rule):
    meta = RuleMeta(
        id="RT004",
        name="install-command-target",
        group="dependency_consistency",
        description=(
            "Documented 'pip install -r FILE', 'pip install .' and 'pip install .[extra]' "
            "commands must refer to requirement files, installable directories and extras "
            "that exist."
        ),
        severity=Severity.HIGH,
        applies_to=("*.md", "requirements*.txt", "pyproject.toml", "setup.cfg", "setup.py"),
        evidence_requirements=(
            "The documented command line and the repository paths or manifest entries checked."
        ),
        remediation=(
            "Correct the documented command, or add the missing requirements file, packaging "
            "metadata or optional-dependency group."
        ),
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return any(
            parse_pip_install(list(cmd.argv)) is not None
            for doc in ctx.docs
            for cmd in doc.commands
        )

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, int, str]] = set()
        for doc in ctx.docs:
            for cmd in doc.commands:
                pip = parse_pip_install(list(cmd.argv))
                if pip is None:
                    continue
                ctx.count("install_commands")
                cmd_ev = observed("Documented install command", cmd.file, cmd.line, cmd.raw)
                for req in pip.requirements:
                    if (cmd.file, cmd.line, f"-r {req}") not in seen:
                        seen.add((cmd.file, cmd.line, f"-r {req}"))
                        findings.extend(
                            self._requirements_file(ctx, cmd.file, cmd.line, req, cmd_ev)
                        )
                for target in (*pip.editable, *pip.targets):
                    key = (cmd.file, cmd.line, target)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.extend(self._local_target(ctx, cmd.file, cmd.line, target, cmd_ev))
        return findings

    def _requirements_file(
        self, ctx: AuditContext, file: str, line: int, req: str, cmd_ev: EvidenceItem
    ) -> list[Finding]:
        if _skippable(req):
            return []
        cands = candidate_paths(file, req)
        lookup, match = best_lookup(ctx, cands)
        tried = observed("Paths looked up: " + ", ".join(f"'{c}'" for c in cands))
        if lookup.exists and match is not None:
            return [
                self.finding(
                    status=Status.VERIFIED,
                    title=f"Requirements file '{req}' exists",
                    explanation="The file named in the documented install command is present.",
                    expected=f"'{req}' exists",
                    observed_text=f"Found '{match}'",
                    evidence=[cmd_ev, observed("Requirements file found", match)],
                    file=file,
                    line=line,
                    subject=f"-r {req}",
                )
            ]
        status = Status.WARNING if lookup.state is PathState.IGNORED else Status.CONTRADICTED
        if lookup.state is PathState.EXCLUDED:
            status = Status.UNVERIFIABLE
        return [
            self.finding(
                status=status,
                title=f"Documented requirements file '{req}' not found",
                explanation=(
                    "'pip install -r' would fail because the requirements file does not exist"
                    + (" (it is git-ignored)." if lookup.state is PathState.IGNORED else ".")
                ),
                expected=f"'{req}' exists",
                observed_text=f"State: {lookup.state.value}",
                evidence=[cmd_ev, tried],
                file=file,
                line=line,
                subject=f"-r {req}",
                severity=Severity.INFO if status is Status.UNVERIFIABLE else None,
                manual_check=f"Check whether {', '.join(cands)} exists.",
            )
        ]

    def _local_target(
        self, ctx: AuditContext, file: str, line: int, target: str, cmd_ev: EvidenceItem
    ) -> list[Finding]:
        path, extras = split_extras(target)
        if not (path in (".", "..") or path.startswith(("./", "../"))) or _skippable(path):
            return []
        resolved = resolve_reference("", path)
        if resolved.rel is None:
            return []
        directory = resolved.rel
        if directory and not ctx.index.is_dir(directory):
            lookup = ctx.index.lookup(directory)
            return [
                self.finding(
                    status=Status.CONTRADICTED if not lookup.exists else Status.WARNING,
                    title=f"Documented install path '{path}' is not a directory",
                    explanation="'pip install' needs a project directory containing packaging metadata.",
                    expected=f"Directory '{directory}' exists",
                    observed_text=f"State: {lookup.state.value}",
                    evidence=[cmd_ev, observed(f"Looked up '{directory}'")],
                    file=file,
                    line=line,
                    subject=target,
                )
            ]
        found = [n for n in _PACKAGING_FILES if ctx.index.is_file(posix_join(directory, n))]
        if not found:
            return [
                self.finding(
                    status=Status.CONTRADICTED,
                    title=f"'{path}' is not installable: no packaging metadata",
                    explanation=(
                        f"'pip install {target}' needs pyproject.toml, setup.py or setup.cfg in "
                        f"'{directory or '.'}', but none exists."
                    ),
                    expected="pyproject.toml, setup.py or setup.cfg",
                    observed_text="None of the packaging files exist",
                    evidence=[cmd_ev, observed("Searched for " + ", ".join(_PACKAGING_FILES))],
                    file=file,
                    line=line,
                    subject=target,
                    remediation="Add packaging metadata (pyproject.toml) or fix the install path.",
                )
            ]
        install_ev = observed("Packaging metadata found", posix_join(directory, found[0]))
        if not extras:
            return [
                self.finding(
                    status=Status.VERIFIED,
                    title=f"'{path}' contains packaging metadata",
                    explanation="The documented install target has packaging files.",
                    expected="Packaging metadata present",
                    observed_text=f"Found {', '.join(found)}",
                    evidence=[cmd_ev, install_ev],
                    file=file,
                    line=line,
                    subject=target,
                )
            ]
        return [self._check_extras(ctx, file, line, target, directory, extras, cmd_ev, install_ev)]

    def _check_extras(
        self,
        ctx: AuditContext,
        file: str,
        line: int,
        target: str,
        directory: str,
        extras: tuple[str, ...],
        cmd_ev: EvidenceItem,
        install_ev: EvidenceItem,
    ) -> Finding:
        manifests = ctx.project.manifests if directory == "" else []
        unknown = (
            directory != ""
            or not manifests
            or any(m.extras_unknown for m in manifests)
            or any(getattr(m, "has_poetry", False) for m in manifests)
        )
        known = {canonicalize_name(e) for m in manifests for e in m.extras}
        missing = [e for e in extras if canonicalize_name(e) not in known]
        if not missing:
            return self.finding(
                status=Status.VERIFIED,
                title=f"Extras [{','.join(extras)}] are declared",
                explanation="Every extra in the documented command exists in the manifests.",
                expected=f"Extras {', '.join(extras)} declared",
                observed_text=f"Declared extras: {', '.join(sorted(known)) or '(none)'}",
                evidence=[cmd_ev, install_ev],
                file=file,
                line=line,
                subject=target,
            )
        if unknown:
            return self.finding(
                status=Status.UNVERIFIABLE,
                title=f"Cannot verify extras [{','.join(missing)}]",
                explanation=(
                    "Optional dependencies could not be determined statically (nested project, "
                    "dynamic setup.py or an unsupported build tool)."
                ),
                expected=f"Extras {', '.join(missing)} declared",
                observed_text="Extras could not be determined",
                evidence=[cmd_ev, install_ev],
                file=file,
                line=line,
                subject=target,
                severity=Severity.LOW,
            )
        return self.finding(
            status=Status.CONTRADICTED,
            title=f"Extra [{','.join(missing)}] is not declared",
            explanation="pip would warn that the project does not provide this extra and skip it.",
            expected=f"Extras {', '.join(missing)} in optional-dependencies / extras_require",
            observed_text=f"Declared extras: {', '.join(sorted(known)) or '(none)'}",
            evidence=[
                cmd_ev,
                install_ev,
                inferred("Extra names are compared after PEP 503 normalisation."),
            ],
            file=file,
            line=line,
            subject=target,
            remediation="Declare the extra under [project.optional-dependencies] or fix the command.",
        )


class MissingDependencyManifest(Rule):
    meta = RuleMeta(
        id="RT006",
        name="missing-dependency-manifest",
        group="dependency_consistency",
        description=(
            "A repository containing Python sources should declare its dependencies in "
            "requirements.txt, pyproject.toml, setup.cfg or setup.py."
        ),
        severity=Severity.MEDIUM,
        applies_to=("*.py", "requirements*.txt", "pyproject.toml", "setup.cfg", "setup.py"),
        evidence_requirements="A Python source file and the list of manifest names searched for.",
        remediation="Add a pyproject.toml (preferred) or requirements.txt declaring dependencies.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return ctx.project.has_python_sources

    def check(self, ctx: AuditContext) -> list[Finding]:
        if ctx.project.manifest_count:
            return []
        first_py = next((rel for rel in sorted(ctx.index.files) if rel.endswith(".py")), None)
        evidence = [observed("A Python source file exists", first_py)]
        evidence.append(
            observed(
                "No requirements*.txt, pyproject.toml, setup.cfg or setup.py found at the root"
            )
        )
        return [
            self.finding(
                status=Status.WARNING,
                title="No dependency manifest found",
                explanation=(
                    "The repository contains Python code but declares no dependencies, so "
                    "installation instructions cannot be verified and users cannot reproduce "
                    "the environment."
                ),
                expected="A dependency manifest at the repository root",
                observed_text="No manifest found",
                evidence=evidence,
                file=None,
                subject="dependency-manifest",
                confidence=Confidence.MEDIUM,
            )
        ]


class UnavailableLocalDependency(Rule):
    meta = RuleMeta(
        id="RT007",
        name="unavailable-local-dependency",
        group="dependency_consistency",
        description=(
            "Local dependency references ('-r other.txt', '-e ./pkg', relative file: URLs, "
            "uv path sources) must point at paths that exist."
        ),
        severity=Severity.HIGH,
        applies_to=("requirements*.txt", "pyproject.toml"),
        evidence_requirements="The manifest line and the repository paths that were looked up.",
        remediation="Fix or restore the referenced path, or remove the stale dependency entry.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return bool(ctx.project.requirements or ctx.project.pyprojects)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        for req_file in ctx.project.requirements:
            base = posix_dirname(req_file.path)
            for entry in req_file.entries:
                if entry.target is None or entry.kind not in (
                    "include", "constraint", "editable", "path", "requirement"
                ):  # fmt: skip
                    continue
                target = entry.target.removeprefix("file:")
                if _skippable(target) or target.startswith("/") or target.startswith("//"):
                    continue
                relative_to_file = entry.kind in ("include", "constraint")
                ctx.count("local_dependencies")
                findings.extend(
                    self._check(ctx, req_file.path, entry.line, target, base, relative_to_file)
                )
        for pyproject in ctx.project.pyprojects:
            for name, path in pyproject.uv_path_sources:
                if _skippable(path) or path.startswith("/"):
                    continue
                ctx.count("local_dependencies")
                findings.extend(self._check(ctx, pyproject.path, None, path, "", False, name))
            for dep in pyproject.dependencies:
                url = dep.requirement.url if dep.requirement else None
                if url and url.startswith("file:") and not url.startswith("file:/"):
                    target = url.removeprefix("file:")
                    if not _skippable(target):
                        ctx.count("local_dependencies")
                        findings.extend(
                            self._check(ctx, pyproject.path, dep.line, target, "", False)
                        )
        return findings

    def _check(
        self,
        ctx: AuditContext,
        file: str,
        line: int | None,
        target: str,
        base: str,
        relative_to_file: bool,
        label: str | None = None,
    ) -> list[Finding]:
        bases = [base, ""] if relative_to_file else ["", base]
        cands: list[str] = []
        escaped = False
        for b in bases:
            resolved = resolve_reference(b, target)
            if resolved.rel is None:
                escaped = True
            elif resolved.rel not in cands:
                cands.append(resolved.rel)
        entry_ev = file_evidence(ctx, "Local dependency reference", file, line)
        if not cands and escaped:
            return [
                self.finding(
                    status=Status.WARNING,
                    title=f"Local dependency '{target}' points outside the repository",
                    explanation="It cannot be verified from this repository and breaks fresh clones.",
                    expected="A path inside the repository",
                    observed_text="Path escapes the repository root",
                    evidence=[entry_ev],
                    file=file,
                    line=line,
                    subject=target,
                )
            ]
        lookup, _ = best_lookup(ctx, cands)
        if lookup.exists:
            return []
        return [
            self.finding(
                status=Status.CONTRADICTED,
                title=f"Local dependency path '{target}' does not exist",
                explanation=(
                    "Installing from this manifest would fail because the referenced path is "
                    "missing." + (f" (dependency: {label})" if label else "")
                ),
                expected=f"One of {', '.join(cands)} exists",
                observed_text=f"State: {lookup.state.value}",
                evidence=[entry_ev, observed("Paths looked up: " + ", ".join(cands))],
                file=file,
                line=line,
                subject=target,
            )
        ]
