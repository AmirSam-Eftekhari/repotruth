"""RT001: broken internal documentation links."""

from repotruth.analyzers.context import AuditContext
from repotruth.evidence import inferred, observed
from repotruth.models.findings import Confidence, EvidenceItem, Finding, Severity, Status
from repotruth.models.rules import RuleMeta
from repotruth.rules.base import Rule
from repotruth.scanner import PathState
from repotruth.security.paths import (
    Destination,
    DestinationKind,
    classify_destination,
    resolve_reference,
)
from repotruth.utils.text import posix_dirname

_SKIP_FRAGMENTS = {"", "top", "readme"}
_MARKDOWN_SUFFIXES = (".md", ".markdown")


class BrokenInternalLink(Rule):
    meta = RuleMeta(
        id="RT001",
        name="broken-internal-link",
        group="broken_internal_links",
        description=(
            "Relative Markdown links, images and in-page anchors must point at files, "
            "directories or headings that exist in the repository."
        ),
        severity=Severity.MEDIUM,
        applies_to=("*.md", "*.markdown"),
        evidence_requirements=(
            "The documentation line containing the link and the repository paths that were "
            "looked up."
        ),
        remediation="Fix the link target, restore the missing file, or remove the stale link.",
        version="1.0.0",
    )

    def applies(self, ctx: AuditContext) -> bool:
        return bool(ctx.docs)

    def check(self, ctx: AuditContext) -> list[Finding]:
        findings: list[Finding] = []
        os_absolute = 0
        for doc in ctx.docs:
            base_dir = posix_dirname(doc.path)
            for link in doc.markdown.links:
                dest = classify_destination(link.destination)
                if dest.kind in (DestinationKind.EXTERNAL, DestinationKind.EMPTY):
                    continue
                if dest.kind is DestinationKind.OS_ABSOLUTE:
                    os_absolute += 1
                    continue
                ctx.count("links")
                doc_ev = observed(
                    f"{link.kind} in documentation",
                    doc.path,
                    link.line,
                    doc.markdown.lines[link.line - 1],
                )
                if dest.kind is DestinationKind.INVALID:
                    findings.append(self._invalid(doc.path, link.line, link.destination, doc_ev))
                elif dest.kind is DestinationKind.ANCHOR:
                    anchor = self._check_anchor(
                        doc.path, link.line, dest.fragment, doc.markdown.anchors, doc_ev
                    )
                    if anchor:
                        findings.append(anchor)
                else:
                    findings.extend(
                        self._check_path(ctx, doc.path, base_dir, link.line, dest, doc_ev)
                    )
        if os_absolute:
            ctx.note(f"{os_absolute} link(s) to absolute operating-system paths were not checked.")
        return findings

    def _invalid(self, file: str, line: int, raw: str, doc_ev: EvidenceItem) -> Finding:
        return self.finding(
            status=Status.WARNING,
            title="Link destination contains control characters",
            explanation="The destination cannot be resolved to a repository path.",
            expected="A link destination made of printable characters",
            observed_text="Control characters in destination",
            evidence=[doc_ev],
            file=file,
            line=line,
            subject=raw,
        )

    def _check_anchor(
        self, file: str, line: int, fragment: str, anchors: set[str], doc_ev: EvidenceItem
    ) -> Finding | None:
        if fragment.lower() in _SKIP_FRAGMENTS or fragment.lower() in anchors:
            return None
        return self.finding(
            status=Status.CONTRADICTED,
            title=f"Anchor '#{fragment}' does not match any heading",
            explanation=(
                "The link targets a heading anchor that no heading in this document produces "
                "(GitHub-style slugs)."
            ),
            expected=f"A heading in {file} whose anchor is '{fragment.lower()}'",
            observed_text=f"{len(anchors)} anchors found; none match",
            evidence=[doc_ev, inferred("Anchors were computed with GitHub's slug algorithm.")],
            file=file,
            line=line,
            subject=f"#{fragment}",
            confidence=Confidence.MEDIUM,
            manual_check=f"Check the headings of {file} against the anchor '#{fragment}'.",
        )

    def _check_path(
        self,
        ctx: AuditContext,
        file: str,
        base_dir: str,
        line: int,
        dest: Destination,
        doc_ev: EvidenceItem,
    ) -> list[Finding]:
        resolved = resolve_reference(base_dir, dest.path, root_relative=dest.root_relative)
        subject = dest.path + (f"#{dest.fragment}" if dest.fragment else "")
        if resolved.rel is None:
            return [
                self.finding(
                    status=Status.WARNING,
                    title="Link resolves outside the repository root",
                    explanation=(
                        "The destination climbs above the repository root, so it cannot be "
                        "verified from this repository and will not work for other readers."
                    ),
                    expected="A path inside the repository",
                    observed_text=f"'{dest.path}' escapes the root",
                    evidence=[doc_ev],
                    file=file,
                    line=line,
                    subject=subject,
                )
            ]
        rel = resolved.rel
        lookup = ctx.index.lookup(rel)
        if lookup.exists:
            return self._check_target_anchor(ctx, file, line, rel, lookup.state, dest, doc_ev)
        tried = observed(f"Looked up '{rel}' in the repository index")
        if lookup.state is PathState.IGNORED:
            return [
                self.finding(
                    status=Status.WARNING,
                    title=f"Link target '{rel}' is git-ignored",
                    explanation=(
                        "The target matches .gitignore rules, so it is not part of the "
                        "repository and will be missing for anyone who clones it."
                    ),
                    expected=f"'{rel}' tracked in the repository",
                    observed_text="Path is git-ignored",
                    evidence=[doc_ev, tried],
                    file=file,
                    line=line,
                    subject=subject,
                    confidence=Confidence.MEDIUM,
                )
            ]
        if lookup.state is PathState.EXCLUDED:
            return [
                self.finding(
                    status=Status.UNVERIFIABLE,
                    title=f"Link target '{rel}' is in an excluded directory",
                    explanation="The target is excluded by configuration, so it was not inspected.",
                    expected=f"'{rel}' exists",
                    observed_text="Path is excluded by scanner configuration",
                    evidence=[doc_ev, tried],
                    file=file,
                    line=line,
                    subject=subject,
                    severity=Severity.INFO,
                )
            ]
        evidence = [doc_ev, tried]
        hint = ""
        if lookup.case_variant:
            hint = f" A path differing only by letter case exists: '{lookup.case_variant}'."
            evidence.append(inferred(f"Case-insensitive match: {lookup.case_variant}"))
        return [
            self.finding(
                status=Status.CONTRADICTED,
                title=f"Broken link: '{rel}' does not exist",
                explanation=f"The documentation links to a path that is not in the repository.{hint}",
                expected=f"'{rel}' exists",
                observed_text="No such file or directory",
                evidence=evidence,
                file=file,
                line=line,
                subject=subject,
                manual_check=f"Check that '{rel}' exists relative to the repository root.",
            )
        ]

    def _check_target_anchor(
        self,
        ctx: AuditContext,
        file: str,
        line: int,
        rel: str,
        state: PathState,
        dest: Destination,
        doc_ev: EvidenceItem,
    ) -> list[Finding]:
        fragment = dest.fragment.lower()
        if (
            state is not PathState.FILE
            or fragment in _SKIP_FRAGMENTS
            or not rel.lower().endswith(_MARKDOWN_SUFFIXES)
        ):
            return []
        target = ctx.markdown_for(rel)
        if target is None or fragment in target.anchors:
            return []
        return [
            self.finding(
                status=Status.CONTRADICTED,
                title=f"Anchor '#{dest.fragment}' not found in {rel}",
                explanation="The file exists but has no heading producing this anchor.",
                expected=f"A heading in {rel} with anchor '{fragment}'",
                observed_text=f"{len(target.anchors)} anchors found; none match",
                evidence=[doc_ev, observed("Target document inspected", rel)],
                file=file,
                line=line,
                subject=f"{dest.path}#{dest.fragment}",
                confidence=Confidence.MEDIUM,
            )
        ]
