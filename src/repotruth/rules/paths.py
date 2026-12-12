"""RT002: files and directories mentioned in code spans that do not exist."""

import re

from repotruth.analyzers.context import AuditContext
from repotruth.evidence import inferred, observed
from repotruth.models.findings import Confidence, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.rules.base import Rule, best_lookup, candidate_paths
from repotruth.scanner import PathLookup, PathState, RepoIndex

KNOWN_EXTENSIONS = frozenset(
    {"py", "md", "txt", "toml", "yaml", "yml", "json", "cfg", "ini", "rst", "lock", "sh",
     "ps1", "bat", "html", "css", "js", "ts", "in", "csv"}
)  # fmt: skip
WELL_KNOWN_NAMES = frozenset({"Makefile", "Dockerfile", "Pipfile", "Procfile", "LICENSE", "NOTICE"})
GENERATED_DIRS = frozenset(
    {"dist", "build", "htmlcov", "coverage", "site", "_build", "out", "target", "node_modules",
     ".venv", "venv", "env", ".tox", ".nox", "__pycache__", ".mypy_cache", ".pytest_cache",
     ".repotruth", "output", "outputs", "reports", "report", "tmp", "temp", "logs", "log",
     ".git"}
)  # fmt: skip
_PLACEHOLDER = re.compile(
    r"[<>${}%*?\[\]|,;=:@!]|\.\.\.|path/to|your[-_]|my[-_]|example|\bfoo|\bbar|xxx|<.*>",
    re.IGNORECASE,
)
_SEGMENT = re.compile(r"^[\w.+~-]+$", re.UNICODE)


def path_candidate(text: str, index: RepoIndex) -> tuple[str, bool] | None:
    """Decide whether a code span is a checkable path.

    Returns ``(path, strong)`` or ``None``. "Strong" means the span is explicit
    enough (``./x``, a trailing slash with a slash inside, or a first segment that
    exists in the repository) that a missing target is a real contradiction.
    """
    t = text.strip()
    if not t or len(t) > 200 or any(ch.isspace() for ch in t) or t.startswith(("-", "/", "~")):
        return None
    if "://" in t or _PLACEHOLDER.search(t):
        return None
    t = t.replace("\\", "/")
    explicit = t.startswith(("./", "../"))
    trailing = t.endswith("/")
    core = t.rstrip("/")
    segments = [s for s in core.split("/") if s not in ("", ".")]
    if not segments or not all(s == ".." or _SEGMENT.match(s) for s in segments):
        return None
    last = segments[-1]
    ext = last.rsplit(".", 1)[-1].lower() if "." in last else ""
    known_file = ext in KNOWN_EXTENSIONS or last in WELL_KNOWN_NAMES
    has_slash = len(segments) > 1
    first_exists = segments[0] in index.top_level_names()
    if not (known_file or trailing or (has_slash and (explicit or first_exists))):
        return None
    if ext and not known_file and not trailing and not explicit:
        return None
    strong = explicit or first_exists or (trailing and has_slash)
    return "/".join(segments), strong


class MissingReferencedPath(Rule):
    meta = RuleMeta(
        id="RT002",
        name="missing-referenced-path",
        group="missing_referenced_files",
        description=(
            "Files and directories named in inline code in the documentation should exist "
            "in the repository."
        ),
        severity=Severity.MEDIUM,
        applies_to=("*.md", "*.markdown"),
        evidence_requirements=(
            "The documentation line and every candidate repository path that was looked up."
        ),
        remediation=(
            "Update the documentation to the correct path, add the missing file, or add the "
            "reference to rules.RT002.ignore_subjects if it is intentionally generated."
        ),
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return bool(ctx.docs)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        generated_skipped = 0
        for doc in ctx.docs:
            seen: set[tuple[int, str]] = set()
            for span in doc.markdown.code_spans:
                candidate = path_candidate(span.text, ctx.index)
                if candidate is None or (span.line, span.text) in seen:
                    continue
                seen.add((span.line, span.text))
                ref, strong = candidate
                ctx.count("path_references")
                cands = candidate_paths(doc.path, ref)
                if not cands:
                    continue
                lookup, _match = best_lookup(ctx, cands)
                if lookup.exists:
                    continue
                if ref.split("/", 1)[0].lower() in GENERATED_DIRS:
                    generated_skipped += 1
                    continue
                findings.append(self._finding(ctx, doc.path, span.line, ref, cands, strong, lookup))
        if generated_skipped:
            ctx.note(
                f"{generated_skipped} reference(s) to conventionally generated paths "
                "(dist/, build/, .venv/, ...) were not checked."
            )
        return findings

    def _finding(
        self,
        ctx: AuditContext,
        file: str,
        line: int,
        ref: str,
        cands: list[str],
        strong: bool,
        lookup: PathLookup,
    ) -> Finding:
        doc_ev = observed("Inline code reference", file, line, ctx.doc_line(file, line))
        tried = observed("Paths looked up: " + ", ".join(f"'{c}'" for c in cands))
        reason = inferred(
            "The code span was interpreted as a repository path because "
            + (
                "it is explicit or starts with an existing top-level entry."
                if strong
                else "it has a recognised file extension."
            )
        )
        if lookup.state is PathState.IGNORED:
            return self.finding(
                status=Status.WARNING,
                title=f"Referenced path '{ref}' is git-ignored",
                explanation="The path matches .gitignore rules, so it is absent from a fresh clone.",
                expected=f"'{ref}' tracked in the repository",
                observed_text="Path is git-ignored",
                evidence=[doc_ev, tried, reason],
                confidence=Confidence.MEDIUM,
                file=file,
                line=line,
                subject=ref,
            )
        if lookup.state is PathState.EXCLUDED:
            return self.finding(
                status=Status.UNVERIFIABLE,
                title=f"Referenced path '{ref}' is in an excluded directory",
                explanation="The path is excluded by scanner configuration and was not inspected.",
                expected=f"'{ref}' exists",
                observed_text="Excluded by configuration",
                evidence=[doc_ev, tried],
                severity=Severity.INFO,
                file=file,
                line=line,
                subject=ref,
            )
        hint = (
            f" A path differing only by letter case exists: '{lookup.case_variant}'."
            if lookup.case_variant
            else ""
        )
        return self.finding(
            status=Status.CONTRADICTED if strong else Status.WARNING,
            title=f"Referenced path '{ref}' does not exist",
            explanation=(
                "The documentation mentions a path that is not in the repository."
                + hint
                + ("" if strong else " It may be a generated or example file name.")
            ),
            expected=f"'{ref}' exists",
            observed_text="No such file or directory",
            evidence=[doc_ev, tried, reason],
            confidence=Confidence.MEDIUM if strong else Confidence.LOW,
            severity=None if strong else Severity.LOW,
            manual_check=f"Check whether any of {', '.join(cands)} exists.",
            file=file,
            line=line,
            subject=ref,
        )
