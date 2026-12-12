"""Configuration rules: RT008 (unanalysable files) and RT009 (documented keys)."""

from repotruth.analyzers.context import AuditContext
from repotruth.evidence import inferred, observed
from repotruth.exceptions import ParseError
from repotruth.models.findings import Confidence, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.parsers import flatten_keys, parse_config
from repotruth.rules.base import Rule, best_lookup, candidate_paths, file_evidence

_SEVERITY = {
    "syntax": Severity.HIGH,
    "structure": Severity.MEDIUM,
    "too_large": Severity.MEDIUM,
    "unreadable": Severity.MEDIUM,
}
_EXPECTED = {
    "syntax": "Syntactically valid file",
    "structure": "Manifest fields of the documented types",
    "too_large": "File within audit.max_file_size_mb",
    "unreadable": "A readable text file",
}


class UnanalyzableFile(Rule):
    meta = RuleMeta(
        id="RT008",
        name="unanalyzable-file",
        group="configuration_consistency",
        description=(
            "Configuration, manifest and documentation files must be readable, within the "
            "size limit and syntactically valid (TOML, YAML, JSON, INI, requirements, setup.py)."
        ),
        severity=Severity.HIGH,
        applies_to=("*.toml", "*.yaml", "*.yml", "*.json", "*.ini", "*.cfg", "*.md", "setup.py"),
        evidence_requirements="The file path and, when known, the line of the syntax error.",
        remediation="Fix the syntax error, raise audit.max_file_size_mb, or exclude the file.",
        version="1.0.0",
    )

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        ctx.count("files_parsed", len(ctx.project.config_files) + ctx.project.manifest_count)
        for issue in ctx.project.issues:
            ev = (
                file_evidence(ctx, f"{issue.kind} problem", issue.file, issue.line)
                if issue.line
                else observed(f"{issue.kind} problem: {issue.message}", issue.file)
            )
            findings.append(
                self.finding(
                    status=Status.ERROR,
                    title=f"{issue.file} could not be analysed ({issue.kind})",
                    explanation=issue.message,
                    expected=_EXPECTED.get(issue.kind, "A valid file"),
                    observed_text=issue.message,
                    evidence=[ev, observed(issue.message, issue.file, issue.line)],
                    file=issue.file,
                    line=issue.line,
                    subject=issue.file,
                    severity=_SEVERITY.get(issue.kind, Severity.MEDIUM),
                    discriminator=issue.kind,
                )
            )
        return findings


class DocumentedConfigKey(Rule):
    meta = RuleMeta(
        id="RT009",
        name="documented-config-key",
        group="configuration_consistency",
        description=(
            "Keys and tables shown in a documentation configuration snippet that names a "
            "repository config file should exist in that file."
        ),
        severity=Severity.LOW,
        applies_to=("*.md", "*.toml", "*.yaml", "*.yml", "*.json", "*.ini", "*.cfg"),
        evidence_requirements="The documentation snippet and the config file that was compared.",
        remediation=(
            "Update the snippet or add the missing keys. Ignore the finding if the snippet "
            "shows how users should configure their own project."
        ),
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return any(snippet.referenced_file for doc in ctx.docs for snippet in doc.snippets)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        unparsable = 0
        for doc in ctx.docs:
            for snippet in doc.snippets:
                if snippet.referenced_file is None:
                    continue
                cands = candidate_paths(doc.path, snippet.referenced_file)
                lookup, match = best_lookup(ctx, cands)
                if not lookup.exists or match is None:
                    continue
                config = ctx.project.config_files.get(match)
                if config is None or config.fmt != snippet.fmt:
                    continue
                try:
                    documented = flatten_keys(parse_config(snippet.text, snippet.fmt))
                except ParseError:
                    unparsable += 1
                    continue
                if not documented:
                    continue
                ctx.count("config_snippets")
                missing = sorted(k for k in documented if k not in config.keys)
                snippet_ev = observed(
                    f"Documentation snippet for {match}", snippet.file, snippet.line,
                    snippet.text.split("\n", 1)[0],
                )  # fmt: skip
                if not missing:
                    findings.append(
                        self.finding(
                            status=Status.VERIFIED,
                            title=f"Documented keys exist in {match}",
                            explanation="Every key and table in the snippet is present in the file.",
                            expected=f"{len(documented)} documented keys present",
                            observed_text="All keys found",
                            evidence=[snippet_ev, observed("Config file compared", match)],
                            file=snippet.file,
                            line=snippet.line,
                            subject=match,
                        )
                    )
                    continue
                shown = ", ".join(missing[:10]) + (" …" if len(missing) > 10 else "")
                findings.append(
                    self.finding(
                        status=Status.WARNING,
                        title=f"{len(missing)} documented key(s) missing from {match}",
                        explanation=(
                            f"The snippet shows keys that {match} does not contain: {shown}. "
                            "The snippet may instead describe configuration for users of the project."
                        ),
                        expected=f"Keys present in {match}",
                        observed_text=f"Missing: {shown}",
                        evidence=[
                            snippet_ev,
                            observed(f"{len(config.keys)} keys found in the file", match),
                            inferred(
                                "Documented keys were compared by dotted path; values were not compared."
                            ),
                        ],
                        file=snippet.file,
                        line=snippet.line,
                        subject=match,
                        confidence=Confidence.LOW,
                    )
                )
        if unparsable:
            ctx.note(
                f"{unparsable} configuration snippet(s) were not valid fragments and were skipped."
            )
        return findings
