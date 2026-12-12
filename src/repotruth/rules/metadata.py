"""RT014: files and modules referenced by project metadata must exist."""

from repotruth.analyzers.context import AuditContext
from repotruth.evidence import observed
from repotruth.models.findings import Confidence, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.parsers.types import EntryPoint
from repotruth.rules.base import Rule, best_lookup, file_evidence
from repotruth.utils.text import posix_join


class ProjectMetadataReference(Rule):
    meta = RuleMeta(
        id="RT014",
        name="project-metadata-reference",
        group="project_metadata_consistency",
        description=(
            "Files and modules referenced by packaging metadata (readme, license files, "
            "console-script targets, long_description) must exist; a repository should have a "
            "README."
        ),
        severity=Severity.HIGH,
        applies_to=("pyproject.toml", "setup.cfg", "setup.py", "README*"),
        evidence_requirements="The metadata line naming the file or module and the paths searched.",
        remediation="Add the missing file or module, or correct the metadata reference.",
        version="1.0.0",
    )

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._readme_present(ctx))
        for pp in ctx.project.pyprojects:
            if pp.readme:
                findings.extend(self._file_ref(ctx, pp.path, pp.readme, "readme"))
            for lic in pp.license_files:
                findings.extend(self._file_ref(ctx, pp.path, lic, "license file"))
            if not pp.has_project_table and not pp.has_poetry:
                findings.append(
                    self.finding(
                        status=Status.UNVERIFIABLE,
                        title="pyproject.toml has no [project] table",
                        explanation=(
                            "Dependencies, entry points and Python constraints cannot be read "
                            "from this layout."
                        ),
                        expected="A [project] table (PEP 621)",
                        observed_text=f"Top-level tables: {', '.join(sorted(pp.top_level_tables)) or '(none)'}",
                        evidence=[observed("pyproject.toml inspected", pp.path)],
                        file=pp.path,
                        subject="project-table",
                        severity=Severity.LOW,
                    )
                )
            elif pp.has_poetry and not pp.has_project_table:
                findings.append(
                    self.finding(
                        status=Status.UNVERIFIABLE,
                        title="Poetry metadata is not analysed",
                        explanation="Only PEP 621 metadata is supported; [tool.poetry] is not read.",
                        expected="A [project] table",
                        observed_text="[tool.poetry] found",
                        evidence=[observed("pyproject.toml inspected", pp.path)],
                        file=pp.path,
                        subject="poetry",
                        severity=Severity.INFO,
                    )
                )
            for where in pp.package_dirs:
                if where not in (".", "") and not ctx.index.is_dir(where):
                    findings.append(self._missing(ctx, pp.path, where, "package directory"))
        for cfg in ctx.project.setup_cfgs:
            if cfg.long_description_file:
                findings.extend(
                    self._file_ref(ctx, cfg.path, cfg.long_description_file, "long_description")
                )
            for where in cfg.package_dirs:
                if where not in (".", "") and not ctx.index.is_dir(where):
                    findings.append(self._missing(ctx, cfg.path, where, "package directory"))
        for manifest in ctx.project.manifests:
            for ep in manifest.entry_points:
                findings.extend(self._entry_point(ctx, ep))
        return findings

    def _readme_present(self, ctx: AuditContext) -> list[Finding]:
        names = [n for n in ctx.index.files_in("") if n.lower().startswith("readme")]
        if names or not ctx.index.files:
            return []
        listing = ", ".join(sorted(ctx.index.top_level_names())[:15])
        return [
            self.finding(
                status=Status.WARNING,
                title="No README found at the repository root",
                explanation="Without a README there is no documentation to audit or for users to follow.",
                expected="README.md at the repository root",
                observed_text="No README* file",
                evidence=[observed(f"Root entries: {listing}")],
                subject="README",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
            )
        ]

    def _missing(self, ctx: AuditContext, file: str, ref: str, what: str) -> Finding:
        return self.finding(
            status=Status.CONTRADICTED,
            title=f"Declared {what} '{ref}' does not exist",
            explanation=f"The packaging metadata references a {what} that is not in the repository.",
            expected=f"'{ref}' exists",
            observed_text="No such file or directory",
            evidence=[observed(f"Metadata {what} '{ref}'", file)],
            file=file,
            subject=ref,
        )

    def _file_ref(self, ctx: AuditContext, file: str, ref: str, what: str) -> list[Finding]:
        ctx.count("metadata_references")
        lookup, _ = best_lookup(ctx, [ref.lstrip("./")])
        if lookup.exists:
            return []
        return [self._missing(ctx, file, ref, what)]

    def _entry_point(self, ctx: AuditContext, ep: EntryPoint) -> list[Finding]:
        module = ep.target.split(":", 1)[0].strip().split("[", 1)[0].strip()
        if not module:
            return []
        ctx.count("metadata_references")
        rel = module.replace(".", "/")
        candidates = [
            f"{base}{rel}{suffix}" for base in ("", "src/") for suffix in (".py", "/__init__.py")
        ]
        if any(ctx.index.is_file(c) for c in candidates):
            return []
        for base in ("", "src/"):  # namespace packages / lookups that bypass the index
            if ctx.index.is_dir(posix_join(base.rstrip("/"), rel)):
                return []
        return [
            self.finding(
                status=Status.CONTRADICTED,
                title=f"Entry point '{ep.name}' targets missing module '{module}'",
                explanation="The console script would fail on import because the module is absent.",
                expected=f"One of {', '.join(candidates)} exists",
                observed_text="Module file not found",
                evidence=[
                    file_evidence(ctx, f"Entry point {ep.name} = {ep.target}", ep.file, ep.line),
                    observed("Searched " + ", ".join(candidates)),
                ],
                file=ep.file,
                line=ep.line,
                subject=ep.target,
                confidence=Confidence.MEDIUM,
                remediation="Fix the entry-point target or add the module (check src/ layout).",
            )
        ]
