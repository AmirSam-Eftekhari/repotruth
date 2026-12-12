"""Audit orchestration: scan, parse, analyse, run rules, assemble the report."""

import platform
import sys
import time
from collections.abc import Callable, Collection
from datetime import UTC, datetime
from pathlib import Path

import pathspec

from repotruth import __version__
from repotruth.analyzers import AuditContext, ParsedDoc, analyze_document, analyze_project
from repotruth.analyzers.project import AnalysisIssue
from repotruth.config import Config
from repotruth.exceptions import FileTooLargeError, UnreadableFileError
from repotruth.integrations.git import read_git_metadata
from repotruth.models.findings import Finding
from repotruth.models.report import (
    AuditReport,
    RuleOutcome,
    ScanMetadata,
    ScanStats,
    build_summary,
)
from repotruth.parsers import parse_markdown
from repotruth.rules import run_rules
from repotruth.scanner import SafeReader, resolve_root, scan_repository

ProgressCallback = Callable[[str, int, int | None], None]


def build_context(
    path: Path,
    config: Config,
    progress: ProgressCallback | None = None,
    notes: Collection[str] = (),
) -> AuditContext:
    """Scan ``path`` and parse documentation and manifests into an :class:`AuditContext`."""

    def tick(stage: str, done: int = 0, total: int | None = None) -> None:
        if progress is not None:
            progress(stage, done, total)

    root = resolve_root(path, config.scanner.discover_root)
    tick("scanning")
    index = scan_repository(root, config, progress)
    reader = SafeReader(
        index, config.audit.max_file_bytes, follow_symlinks=config.scanner.follow_symlinks
    )

    tick("parsing documentation")
    doc_include = pathspec.GitIgnoreSpec.from_lines(config.scanner.docs_include)
    doc_exclude = pathspec.GitIgnoreSpec.from_lines(config.scanner.docs_exclude)
    doc_paths = [
        rel
        for rel in sorted(index.files)
        if doc_include.match_file(rel) and not doc_exclude.match_file(rel)
    ]
    audit_notes = list(notes)
    if len(doc_paths) > config.audit.max_markdown_files:
        audit_notes.append(
            f"{len(doc_paths)} Markdown files found; only the first "
            f"{config.audit.max_markdown_files} were analysed (audit.max_markdown_files)."
        )
        doc_paths = doc_paths[: config.audit.max_markdown_files]

    docs: list[ParsedDoc] = []
    doc_issues: list[AnalysisIssue] = []
    for i, rel in enumerate(doc_paths):
        tick("parsing documentation", i + 1, len(doc_paths))
        try:
            docs.append(analyze_document(parse_markdown(reader.read_text(rel), rel)))
        except FileTooLargeError as exc:
            doc_issues.append(AnalysisIssue(rel, "too_large", str(exc)))
        except UnreadableFileError as exc:
            doc_issues.append(AnalysisIssue(rel, "unreadable", str(exc)))

    referenced_configs: set[str] = set()
    for doc in docs:
        for snippet in doc.snippets:
            if snippet.referenced_file:
                for base in ("", doc.path.rpartition("/")[0]):
                    cand = f"{base}/{snippet.referenced_file}".lstrip("/")
                    if index.is_file(cand):
                        referenced_configs.add(cand)

    long_lines = sum(d.markdown.skipped_long_lines for d in docs)
    if long_lines:
        audit_notes.append(
            f"{long_lines} very long Markdown line(s) were not analysed for links or code spans."
        )

    tick("analysing project")
    project = analyze_project(index, reader, referenced_configs)
    project.issues.extend(doc_issues)
    return AuditContext(
        root=root,
        config=config,
        index=index,
        reader=reader,
        docs=docs,
        project=project,
        notes=audit_notes,
    )


def assemble_report(
    ctx: AuditContext,
    findings: list[Finding],
    outcomes: list[RuleOutcome],
    *,
    started: float,
    started_at: str,
    config_source: Path | None,
) -> AuditReport:
    """Build the final :class:`AuditReport` from rule results."""
    index, project, config = ctx.index, ctx.project, ctx.config
    if config.scanner.follow_symlinks is False and index.symlinks:
        ctx.note(f"{len(index.symlinks)} symlink(s) were recorded but not followed.")
    if any(o.status == "error" for o in outcomes):
        ctx.note("One or more rules failed internally; see the 'rules' section.")
    stats = ScanStats(
        files_indexed=len(index.files),
        directories_indexed=len(index.dirs),
        markdown_documents=len(ctx.docs),
        manifests_parsed=project.manifest_count,
        config_files_parsed=len(project.config_files),
        entries_skipped=len(index.skipped),
        claims_checked=dict(sorted(ctx.checked.items())),
    )
    metadata = ScanMetadata(
        root=str(ctx.root),
        started_at=started_at,
        duration_seconds=round(time.monotonic() - started, 3),
        platform=platform.platform(),
        python_version=sys.version.split()[0],
        strict=config.audit.strict,
        config_source=str(config_source) if config_source else None,
        git=read_git_metadata(ctx.root),
        stats=stats,
        skipped=sorted(index.skipped, key=lambda s: (s.path, s.reason)),
        notes=ctx.notes,
    )
    return AuditReport(
        metadata=metadata,
        summary=build_summary(findings, config.audit.strict),
        rules=outcomes,
        findings=findings,
    )


def run_audit(
    path: Path,
    config: Config,
    *,
    only: Collection[str] = (),
    skip: Collection[str] = (),
    progress: ProgressCallback | None = None,
    config_source: Path | None = None,
    notes: Collection[str] = (),
) -> AuditReport:
    """Audit the repository at ``path`` and return an :class:`AuditReport`.

    The scanned repository is only ever read. Nothing is executed or installed.
    """
    started = time.monotonic()
    started_at = datetime.now(UTC).isoformat(timespec="seconds")
    ctx = build_context(path, config, progress, notes)
    if progress is not None:
        progress("running rules", 0, None)
    findings, outcomes = run_rules(ctx, only, skip)
    return assemble_report(
        ctx, findings, outcomes, started=started, started_at=started_at, config_source=config_source
    )


__all__ = ["ProgressCallback", "__version__", "assemble_report", "build_context", "run_audit"]
