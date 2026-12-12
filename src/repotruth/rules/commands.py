"""Command-consistency rules: RT010, RT011, RT015 (static; nothing is executed)."""

import re

from packaging.utils import canonicalize_name

from repotruth.analyzers.commands import (
    parse_python_invocation,
    parse_test_invocation,
)
from repotruth.analyzers.context import AuditContext
from repotruth.analyzers.docs import DocCommand
from repotruth.evidence import inferred, observed
from repotruth.models.findings import Confidence, EvidenceItem, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.rules.base import Rule, best_lookup, candidate_paths
from repotruth.utils.text import split_lines

_STDLIB_OR_TOOL_MODULES = frozenset(
    {"pip", "venv", "pytest", "unittest", "build", "http", "json", "ensurepip", "coverage", "tox"}
)
_OBSOLETE = (
    (re.compile(r"^python\s+setup\.py\s+(install|develop|test|build|sdist|bdist_wheel|upload)\b"),
     "'python setup.py {0}' is deprecated; use pip, build or pytest instead."),
    (re.compile(r"^easy_install\b"), "'easy_install' is deprecated; use pip instead."),
    (re.compile(r"^(?:python2|pip2)(?:\.\d+)?\b"), "Python 2 commands are obsolete."),
)  # fmt: skip


def _cmd_evidence(cmd: DocCommand) -> EvidenceItem:
    return observed("Documented command", cmd.file, cmd.line, cmd.raw)


class TestCommandConsistency(Rule):
    __test__ = False  # not a pytest test class
    meta = RuleMeta(
        id="RT010",
        name="test-command-consistency",
        group="command_consistency",
        description=(
            "Documented test commands (pytest paths, tox, nox, make targets) must be backed "
            "by files and configuration that exist."
        ),
        severity=Severity.MEDIUM,
        applies_to=("*.md", "tox.ini", "noxfile.py", "Makefile", "pyproject.toml"),
        evidence_requirements="The documented command and the configuration file inspected.",
        remediation="Add the missing configuration or correct the documented test command.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return any(
            parse_test_invocation(list(c.argv)) is not None for d in ctx.docs for c in d.commands
        )

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, int, str]] = set()
        for doc in ctx.docs:
            for cmd in doc.commands:
                inv = parse_test_invocation(list(cmd.argv))
                if inv is None:
                    continue
                key = (cmd.file, cmd.line, inv.tool)
                if key in seen:
                    continue
                seen.add(key)
                ctx.count("test_commands")
                if inv.tool == "tox":
                    findings.extend(
                        self._tool_config(ctx, cmd, "tox", ("tox.ini", "tox.toml"), "tool.tox")
                    )
                elif inv.tool == "nox":
                    findings.extend(self._tool_config(ctx, cmd, "nox", ("noxfile.py",), None))
                elif inv.tool == "make":
                    findings.extend(self._make(ctx, cmd, inv.make_targets))
                elif inv.tool == "pytest":
                    findings.extend(self._pytest(ctx, cmd, inv.paths))
        return findings

    def _tool_config(
        self,
        ctx: AuditContext,
        cmd: DocCommand,
        tool: str,
        names: tuple[str, ...],
        table: str | None,
    ) -> list[Finding]:
        found = [n for n in names if ctx.index.is_file(n)]
        if not found and table:
            for config in ctx.project.config_files.values():
                if config.path == "pyproject.toml" and any(
                    k.startswith(table) for k in config.keys
                ):
                    found = ["pyproject.toml"]
        if found:
            return [
                self.finding(
                    status=Status.VERIFIED,
                    title=f"'{tool}' configuration exists",
                    explanation=f"The documented '{tool}' command has configuration in the repository.",
                    expected=f"{' or '.join(names)} exists",
                    observed_text=f"Found {found[0]}",
                    evidence=[
                        _cmd_evidence(cmd),
                        observed(f"{tool} configuration found", found[0]),
                    ],
                    file=cmd.file,
                    line=cmd.line,
                    subject=tool,
                )
            ]
        return [
            self.finding(
                status=Status.CONTRADICTED,
                title=f"'{tool}' is documented but has no configuration",
                explanation=f"Running '{tool}' would fail or do nothing: no {' / '.join(names)} found.",
                expected=f"{' or '.join(names)} exists",
                observed_text="No configuration file found",
                evidence=[_cmd_evidence(cmd), observed("Searched for " + ", ".join(names))],
                file=cmd.file,
                line=cmd.line,
                subject=tool,
            )
        ]

    def _make(self, ctx: AuditContext, cmd: DocCommand, targets: tuple[str, ...]) -> list[Finding]:
        makefile = next(
            (n for n in ("Makefile", "makefile", "GNUmakefile") if ctx.index.is_file(n)), None
        )
        if makefile is None:
            return [
                self.finding(
                    status=Status.CONTRADICTED,
                    title="'make' is documented but there is no Makefile",
                    explanation="The documented make command cannot run without a Makefile.",
                    expected="Makefile exists",
                    observed_text="No Makefile, makefile or GNUmakefile",
                    evidence=[
                        _cmd_evidence(cmd),
                        observed("Searched for Makefile, makefile, GNUmakefile"),
                    ],
                    file=cmd.file,
                    line=cmd.line,
                    subject="make",
                )
            ]
        try:
            lines = split_lines(ctx.reader.read_text(makefile))
        except Exception:
            return []
        defined = {
            m.group(1) for ln in lines if (m := re.match(r"^([A-Za-z0-9_.-]+)\s*:(?!=)", ln))
        }
        findings: list[Finding] = []
        for target in targets:
            if target in defined:
                continue
            findings.append(
                self.finding(
                    status=Status.CONTRADICTED,
                    title=f"Makefile has no '{target}' target",
                    explanation="The documented make target is not defined in the Makefile.",
                    expected=f"Target '{target}' in {makefile}",
                    observed_text=f"Defined targets: {', '.join(sorted(defined)) or '(none)'}",
                    evidence=[_cmd_evidence(cmd), observed("Makefile inspected", makefile)],
                    file=cmd.file,
                    line=cmd.line,
                    subject=target,
                    confidence=Confidence.MEDIUM,
                )
            )
        return findings

    def _pytest(self, ctx: AuditContext, cmd: DocCommand, paths: tuple[str, ...]) -> list[Finding]:
        findings: list[Finding] = []
        for path in paths:
            cands = candidate_paths(cmd.file, path)
            lookup, _ = best_lookup(ctx, cands)
            if lookup.exists or not cands:
                continue
            findings.append(
                self.finding(
                    status=Status.CONTRADICTED,
                    title=f"pytest target '{path}' does not exist",
                    explanation="The documented pytest invocation names a path missing from the repository.",
                    expected=f"'{path}' exists",
                    observed_text=f"State: {lookup.state.value}",
                    evidence=[_cmd_evidence(cmd), observed("Paths looked up: " + ", ".join(cands))],
                    file=cmd.file,
                    line=cmd.line,
                    subject=path,
                )
            )
        deps = {
            canonicalize_name(d.requirement.name)
            for d in ctx.project.declared_dependencies()
            if d.requirement is not None
        }
        has_config = any(
            ctx.index.is_file(n) for n in ("pytest.ini", "conftest.py", "tests/conftest.py")
        ) or any(
            k.startswith("tool.pytest") for c in ctx.project.config_files.values() for k in c.keys
        )
        if "pytest" in deps or has_config:
            return findings
        if ctx.project.manifest_count == 0:
            return findings
        findings.append(
            self.finding(
                status=Status.WARNING,
                title="pytest is documented but not declared as a dependency",
                explanation="No manifest lists pytest and no pytest configuration exists.",
                expected="pytest declared in a dependency group or extra",
                observed_text="pytest not found in any manifest",
                evidence=[_cmd_evidence(cmd), observed(f"{len(deps)} declared packages inspected")],
                file=cmd.file,
                line=cmd.line,
                subject="pytest",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
            )
        )
        return findings


class CliCommandConsistency(Rule):
    meta = RuleMeta(
        id="RT011",
        name="cli-command-consistency",
        group="command_consistency",
        description=(
            "A documented command named after the project must be declared as a console "
            "script; 'python -m <package>' and 'python script.py' targets must exist."
        ),
        severity=Severity.MEDIUM,
        applies_to=("*.md", "pyproject.toml", "setup.cfg", "setup.py"),
        evidence_requirements="The documented command and the entry-point declarations inspected.",
        remediation="Declare the console script, add the module/script, or fix the documentation.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return bool(ctx.docs)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        scripts = {ep.name.lower(): ep for m in ctx.project.manifests for ep in m.entry_points}
        project = ctx.project.project_name
        project_names = {str(canonicalize_name(project))} if project else set()
        seen: set[tuple[str, int, str]] = set()
        for doc in ctx.docs:
            for cmd in doc.commands:
                argv = list(cmd.argv)
                key = (cmd.file, cmd.line, " ".join(argv[:3]))
                if key in seen:
                    continue
                seen.add(key)
                py = parse_python_invocation(argv)
                if py is not None:
                    findings.extend(self._python(ctx, cmd, py.module, py.script, project_names))
                    continue
                exe = argv[0]
                if exe.lower() in scripts:
                    ctx.count("cli_commands")
                    ep = scripts[exe.lower()]
                    findings.append(
                        self.finding(
                            status=Status.VERIFIED,
                            title=f"Console script '{exe}' is declared",
                            explanation=(
                                "The command exists as an entry point. Sub-commands and options "
                                "are not verified statically."
                            ),
                            expected=f"Entry point '{exe}'",
                            observed_text=f"{ep.name} = {ep.target}",
                            evidence=[
                                _cmd_evidence(cmd),
                                observed("Entry point declared", ep.file, ep.line),
                            ],
                            file=cmd.file,
                            line=cmd.line,
                            subject=exe,
                        )
                    )
                elif str(canonicalize_name(exe)) in project_names:
                    ctx.count("cli_commands")
                    findings.append(
                        self.finding(
                            status=Status.CONTRADICTED,
                            title=f"Command '{exe}' is not a declared console script",
                            explanation=(
                                f"The documentation runs '{exe}', named after the project, but no "
                                "console script with that name is declared."
                            ),
                            expected=f"[project.scripts] {exe} = ...",
                            observed_text=f"Declared scripts: {', '.join(sorted(scripts)) or '(none)'}",
                            evidence=[
                                _cmd_evidence(cmd),
                                inferred("The command name equals the project name."),
                            ],
                            file=cmd.file,
                            line=cmd.line,
                            subject=exe,
                            confidence=Confidence.MEDIUM,
                        )
                    )
        return findings

    def _python(
        self,
        ctx: AuditContext,
        cmd: DocCommand,
        module: str | None,
        script: str | None,
        project_names: set[str],
    ) -> list[Finding]:
        if script is not None:
            ctx.count("cli_commands")
            cands = candidate_paths(cmd.file, script)
            lookup, _ = best_lookup(ctx, cands)
            if lookup.exists or not cands:
                return []
            return [
                self.finding(
                    status=Status.CONTRADICTED,
                    title=f"Documented script '{script}' does not exist",
                    explanation="'python <script>' would fail with 'No such file'.",
                    expected=f"'{script}' exists",
                    observed_text=f"State: {lookup.state.value}",
                    evidence=[_cmd_evidence(cmd), observed("Paths looked up: " + ", ".join(cands))],
                    file=cmd.file,
                    line=cmd.line,
                    subject=script,
                )
            ]
        if module is None or module.split(".")[0] in _STDLIB_OR_TOOL_MODULES:
            return []
        top = module.split(".")[0]
        if str(canonicalize_name(top)) not in project_names:
            return []
        ctx.count("cli_commands")
        rel = module.replace(".", "/")
        roots = ("", "src/")
        pkg_dirs = [f"{r}{rel}" for r in roots]
        found_pkg = next((d for d in pkg_dirs if ctx.index.is_dir(d)), None)
        found_mod = next((f"{d}.py" for d in pkg_dirs if ctx.index.is_file(f"{d}.py")), None)
        if found_pkg is None and found_mod is None:
            return [
                self.finding(
                    status=Status.CONTRADICTED,
                    title=f"Module '{module}' does not exist",
                    explanation="'python -m' would fail because the module is not in the repository.",
                    expected=f"{' or '.join(pkg_dirs)} (package) or {rel}.py",
                    observed_text="Neither package nor module found",
                    evidence=[_cmd_evidence(cmd), observed("Searched " + ", ".join(pkg_dirs))],
                    file=cmd.file,
                    line=cmd.line,
                    subject=module,
                )
            ]
        if found_pkg is not None and not ctx.index.is_file(f"{found_pkg}/__main__.py"):
            return [
                self.finding(
                    status=Status.CONTRADICTED,
                    title=f"Package '{module}' has no __main__.py",
                    explanation="'python -m <package>' needs a __main__.py module.",
                    expected=f"{found_pkg}/__main__.py exists",
                    observed_text="__main__.py not found",
                    evidence=[_cmd_evidence(cmd), observed("Package directory found", found_pkg)],
                    file=cmd.file,
                    line=cmd.line,
                    subject=module,
                )
            ]
        return []


class ObsoleteReference(Rule):
    meta = RuleMeta(
        id="RT015",
        name="obsolete-documentation-reference",
        group="obsolete_references",
        description=(
            "Documentation should not instruct users to run deprecated commands such as "
            "'python setup.py install', 'easy_install' or Python 2 tooling."
        ),
        severity=Severity.LOW,
        applies_to=("*.md",),
        evidence_requirements="The documented command line.",
        remediation="Replace the command with its modern equivalent (pip, build, pytest).",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return any(doc.commands for doc in ctx.docs)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, int]] = set()
        for doc in ctx.docs:
            for cmd in doc.commands:
                text = " ".join(cmd.argv)
                for pattern, message in _OBSOLETE:
                    match = pattern.match(text)
                    if match and (cmd.file, cmd.line) not in seen:
                        seen.add((cmd.file, cmd.line))
                        ctx.count("obsolete_checks")
                        findings.append(
                            self.finding(
                                status=Status.WARNING,
                                title="Documentation uses a deprecated command",
                                explanation=message.format(*match.groups()),
                                expected="A currently supported command",
                                observed_text=text,
                                evidence=[_cmd_evidence(cmd)],
                                file=cmd.file,
                                line=cmd.line,
                                subject=text,
                                confidence=Confidence.MEDIUM,
                            )
                        )
        return findings
