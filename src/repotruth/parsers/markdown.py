"""A small, dependency-free Markdown reader focused on verifiable structure.

It extracts headings, links, images, reference definitions, fenced code blocks
and inline code spans with 1-based line numbers. It is intentionally not a full
CommonMark implementation; known gaps (multi-line links, indented code blocks,
nested emphasis) are listed in ``docs/architecture.md``.
"""

import re
from dataclasses import dataclass, field
from typing import Literal

from repotruth.utils.text import split_lines

_FENCE_OPEN = re.compile(r"^ {0,3}(`{3,}|~{3,})\s*(.*)$")
_ATX = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*?)(?:[ \t]+#+[ \t]*)?$")
_SETEXT = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")
_CODE_SPAN = re.compile(r"(?<!`)(`+)(?!`)(.+?)(?<!`)\1(?!`)")
_DEFINITION = re.compile(r"^ {0,3}\[(?!\^)([^\]]+)\]:[ \t]*(<[^>]*>|\S+)")
_HTML_ATTR = re.compile(r"""\b(?:href|src)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_HTML_ANCHOR = re.compile(r"""\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_LIST_OR_QUOTE = re.compile(r"^\s*(?:[-*+>]|\d+[.)])\s")
#: Lines longer than this are not scanned for links/code spans (guards against quadratic cost).
MAX_INLINE_LINE_LENGTH = 4000


@dataclass(frozen=True, slots=True)
class Heading:
    level: int
    text: str
    line: int
    slug: str


@dataclass(frozen=True, slots=True)
class Link:
    kind: Literal["link", "image", "definition", "html"]
    destination: str
    text: str
    line: int


@dataclass(frozen=True, slots=True)
class CodeBlock:
    lang: str
    info: str
    fence_line: int
    lines: tuple[str, ...]

    @property
    def first_content_line(self) -> int:
        return self.fence_line + 1


@dataclass(frozen=True, slots=True)
class CodeSpan:
    text: str
    line: int


@dataclass(frozen=True, slots=True)
class ProseLine:
    line: int
    text: str


@dataclass
class ParsedMarkdown:
    """Structure extracted from one Markdown document."""

    path: str
    lines: tuple[str, ...]
    headings: list[Heading] = field(default_factory=list)
    links: list[Link] = field(default_factory=list)
    code_blocks: list[CodeBlock] = field(default_factory=list)
    code_spans: list[CodeSpan] = field(default_factory=list)
    prose: list[ProseLine] = field(default_factory=list)
    html_anchors: set[str] = field(default_factory=set)
    #: Number of over-long lines whose inline content was not analysed.
    skipped_long_lines: int = 0

    @property
    def anchors(self) -> set[str]:
        """Lower-cased fragment identifiers a link to this document may target."""
        return {h.slug.lower() for h in self.headings if h.slug} | {
            a.lower() for a in self.html_anchors
        }


def github_slug(text: str) -> str:
    """Approximate GitHub's heading-to-anchor algorithm (without de-duplication)."""
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.replace("`", "").replace("*", "")
    text = text.strip().lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def _parse_destination(s: str, start: int) -> str | None:
    """Parse a link destination beginning at ``s[start]`` (just after ``(``)."""
    i = start
    n = len(s)
    while i < n and s[i] in " \t":
        i += 1
    if i >= n:
        return None
    if s[i] == "<":
        end = s.find(">", i + 1)
        if end == -1:
            return None
        dest = s[i + 1 : end]
        i = end + 1
    else:
        depth = 0
        j = i
        while j < n:
            ch = s[j]
            if ch in " \t":
                break
            if ch == "(":
                depth += 1
            elif ch == ")":
                if depth == 0:
                    break
                depth -= 1
            j += 1
        dest = s[i:j]
        i = j
    while i < n and s[i] in " \t":
        i += 1
    if i < n and s[i] in "\"'":
        quote = s[i]
        end = s.find(quote, i + 1)
        if end == -1:
            return None
        i = end + 1
        while i < n and s[i] in " \t":
            i += 1
    if i < n and s[i] == ")":
        return dest
    return None


def _opening_bracket(s: str, close: int) -> int | None:
    depth = 0
    for i in range(close, -1, -1):
        if s[i] == "]" and (i == 0 or s[i - 1] != "\\"):
            depth += 1
        elif s[i] == "[" and (i == 0 or s[i - 1] != "\\"):
            depth -= 1
            if depth == 0:
                return i
    return None


def _extract_links(scrubbed: str, line_no: int) -> list[Link]:
    found: list[Link] = []
    for match in re.finditer(r"\]\(", scrubbed):
        dest = _parse_destination(scrubbed, match.end())
        if dest is None:
            continue
        opener = _opening_bracket(scrubbed, match.start())
        if opener is None:
            continue
        is_image = opener > 0 and scrubbed[opener - 1] == "!"
        text = scrubbed[opener + 1 : match.start()]
        found.append(Link("image" if is_image else "link", dest, text, line_no))
    return found


def parse_markdown(text: str, path: str) -> ParsedMarkdown:
    """Parse ``text`` (the contents of ``path``) into a :class:`ParsedMarkdown`."""
    lines = split_lines(text)
    doc = ParsedMarkdown(path=path, lines=tuple(lines))
    fence: tuple[str, int, int, str, str] | None = None  # char, length, line, lang, info
    block_lines: list[str] = []
    heading_text_counts: dict[str, int] = {}

    def add_heading(level: int, raw: str, line_no: int) -> None:
        base = github_slug(raw)
        count = heading_text_counts.get(base, 0)
        heading_text_counts[base] = count + 1
        slug = base if count == 0 else f"{base}-{count}"
        doc.headings.append(Heading(level, raw.strip(), line_no, slug))

    for idx, line in enumerate(lines):
        line_no = idx + 1
        if fence is not None:
            char, length, fence_line, lang, info = fence
            stripped = line.strip()
            if stripped and set(stripped) == {char} and len(stripped) >= length:
                doc.code_blocks.append(CodeBlock(lang, info, fence_line, tuple(block_lines)))
                fence = None
                block_lines = []
            else:
                block_lines.append(line)
            continue

        opener = _FENCE_OPEN.match(line)
        if opener and not (opener.group(1)[0] == "`" and "`" in opener.group(2)):
            info = opener.group(2).strip()
            lang = info.split()[0].lower() if info else ""
            lang = lang.strip("{}.")
            fence = (opener.group(1)[0], len(opener.group(1)), line_no, lang, info)
            block_lines = []
            continue

        doc.prose.append(ProseLine(line_no, line))

        atx = _ATX.match(line)
        if atx:
            add_heading(len(atx.group(1)), atx.group(2), line_no)
        elif (
            idx + 1 < len(lines)
            and line.strip()
            and not _LIST_OR_QUOTE.match(line)
            and (setext := _SETEXT.match(lines[idx + 1]))
        ):
            add_heading(1 if setext.group(1)[0] == "=" else 2, line, line_no)

        if len(line) > MAX_INLINE_LINE_LENGTH:
            doc.skipped_long_lines += 1
            continue
        scrubbed = line
        for span in _CODE_SPAN.finditer(line):
            content = span.group(2)
            if len(content) > 1 and content.startswith(" ") and content.endswith(" "):
                content = content[1:-1]
            doc.code_spans.append(CodeSpan(content, line_no))
            scrubbed = (
                scrubbed[: span.start()]
                + " " * (span.end() - span.start())
                + scrubbed[span.end() :]
            )

        definition = _DEFINITION.match(scrubbed)
        if definition:
            doc.links.append(Link("definition", definition.group(2), definition.group(1), line_no))
        doc.links.extend(_extract_links(scrubbed, line_no))
        for attr in _HTML_ATTR.finditer(scrubbed):
            doc.links.append(Link("html", attr.group(1), "", line_no))
        for anchor in _HTML_ANCHOR.finditer(scrubbed):
            doc.html_anchors.add(anchor.group(1))

    if fence is not None:  # unclosed fence runs to end of file (CommonMark behaviour)
        char, _length, fence_line, lang, info = fence
        doc.code_blocks.append(CodeBlock(lang, info, fence_line, tuple(block_lines)))
    return doc
