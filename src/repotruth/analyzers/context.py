"""The immutable-ish bundle of facts handed to every rule."""

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from repotruth.analyzers.docs import ParsedDoc
from repotruth.analyzers.project import ProjectFacts
from repotruth.config import Config
from repotruth.exceptions import RepoTruthError
from repotruth.parsers.markdown import ParsedMarkdown, parse_markdown
from repotruth.scanner import RepoIndex, SafeReader


@dataclass
class AuditContext:
    """Read-only inputs for rules, plus a few bookkeeping counters."""

    root: Path
    config: Config
    index: RepoIndex
    reader: SafeReader
    docs: list[ParsedDoc]
    project: ProjectFacts
    notes: list[str] = field(default_factory=list)
    checked: Counter[str] = field(default_factory=Counter)
    _markdown_cache: dict[str, ParsedMarkdown | None] = field(default_factory=dict, repr=False)

    def count(self, what: str, n: int = 1) -> None:
        """Record that ``n`` claims of kind ``what`` were checked."""
        self.checked[what] += n

    def note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)

    def markdown_for(self, rel: str) -> ParsedMarkdown | None:
        """Parsed Markdown for an indexed file (parsing it on demand), or ``None``."""
        if rel in self._markdown_cache:
            return self._markdown_cache[rel]
        parsed: ParsedMarkdown | None = None
        for doc in self.docs:
            if doc.path == rel:
                parsed = doc.markdown
                break
        if parsed is None and self.index.is_file(rel):
            try:
                parsed = parse_markdown(self.reader.read_text(rel), rel)
            except RepoTruthError:
                parsed = None
        self._markdown_cache[rel] = parsed
        return parsed

    def doc_line(self, rel: str, line: int) -> str:
        """Text of a documentation line (empty string if unavailable)."""
        md = self.markdown_for(rel)
        if md is None or not 0 < line <= len(md.lines):
            return ""
        return md.lines[line - 1]
