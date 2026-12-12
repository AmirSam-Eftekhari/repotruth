"""Extract structured, verifiable claims from parsed Markdown documents.

Only constructs with a clear machine-checkable meaning become claims: link
destinations, code spans, shell commands in code blocks, explicit
Python-version statements and configuration snippets. Free-form prose is never
turned into a claim.
"""

import re
from dataclasses import dataclass, field

from repotruth.parsers.markdown import CodeBlock, ParsedMarkdown
from repotruth.utils.shellparse import normalize_argv, tokenize

SHELL_LANGS = frozenset(
    {"bash", "sh", "shell", "zsh", "fish", "console", "shell-session", "sh-session",
     "terminal", "powershell", "pwsh", "ps1", "cmd", "bat", "batch"}
)  # fmt: skip
WINDOWS_LANGS = frozenset({"powershell", "pwsh", "ps1", "cmd", "bat", "batch"})
CONFIG_LANGS = {"toml": "toml", "yaml": "yaml", "yml": "yaml", "json": "json", "ini": "ini",
                "cfg": "ini"}  # fmt: skip
KNOWN_EXECUTABLES = frozenset(
    {"pip", "pip3", "python", "python3", "py", "pytest", "tox", "nox", "make", "uv", "poetry",
     "pipx", "easy_install", "python2", "pip2", "coverage", "ruff", "mypy", "black", "flake8", "isort", "pre-commit", "twine"}
)  # fmt: skip

_PROMPT = re.compile(r"^\s*(?:\$|>|%|PS [^>\n]*>|PS>)\s+")
_PYTHON_CLAIMS = (
    re.compile(r"\bPython\s*(?:>=|≥|=>)\s*(3\.\d{1,2})\b"),
    re.compile(
        r"\bPython\s*(3\.\d{1,2})(?:\.\d+)?\s*"
        r"(?:\+|or\s+(?:higher|newer|later|above|greater)|and\s+(?:above|up|newer|later|higher))",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:requires?|needs?)\s+(?:at\s+least\s+)?Python\s*(?:>=\s*)?(3\.\d{1,2})\b",
        re.IGNORECASE,
    ),
    re.compile(r"\bat\s+least\s+Python\s*(3\.\d{1,2})\b", re.IGNORECASE),
)
_BADGE_PYTHON = re.compile(r"python-(3\.\d{1,2})(?:%2B|\+)", re.IGNORECASE)
_CONFIG_FILE_TOKEN = re.compile(r"([\w./-]+\.(?:toml|ya?ml|json|ini|cfg))\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class DocCommand:
    """One command segment found in documentation."""

    file: str
    line: int
    raw: str
    argv: tuple[str, ...]
    source: str  # "block" | "inline"
    lang: str


@dataclass(frozen=True, slots=True)
class PythonVersionClaim:
    file: str
    line: int
    text: str
    minimum: str  # e.g. "3.9"


@dataclass(frozen=True, slots=True)
class ConfigSnippet:
    file: str
    line: int
    lang: str
    fmt: str
    text: str
    referenced_file: str | None


@dataclass
class ParsedDoc:
    """A Markdown document plus the claims extracted from it."""

    path: str
    markdown: ParsedMarkdown
    commands: list[DocCommand] = field(default_factory=list)
    python_claims: list[PythonVersionClaim] = field(default_factory=list)
    snippets: list[ConfigSnippet] = field(default_factory=list)


def _is_command_line(line: str, lang: str) -> tuple[bool, str]:
    """Decide whether ``line`` of a code block is a command; return (is_command, text)."""
    stripped = line.strip()
    if not stripped or stripped.startswith(("#", "//", "REM ", "::")):
        return False, ""
    prompt = _PROMPT.match(line)
    text = line[prompt.end() :] if prompt else line
    text = text.strip()
    if lang in {"console", "shell-session", "sh-session", "terminal"} and not prompt:
        return False, ""
    if lang in SHELL_LANGS:
        return True, text
    first = text.split(None, 1)[0] if text else ""
    return (bool(prompt) or first in KNOWN_EXECUTABLES), text


def _block_commands(block: CodeBlock, path: str) -> list[DocCommand]:
    commands: list[DocCommand] = []
    lines = list(block.lines)
    i = 0
    while i < len(lines):
        start = i
        logical = lines[i]
        while (
            block.lang not in WINDOWS_LANGS
            and logical.rstrip().endswith("\\")
            and i + 1 < len(lines)
        ):
            i += 1
            logical = logical.rstrip()[:-1] + " " + lines[i].strip()
        i += 1
        ok, text = _is_command_line(logical, block.lang)
        if not ok:
            continue
        if block.lang in WINDOWS_LANGS:
            text = text.replace("\\", "/")
        commands.extend(
            _segments(text, path, block.first_content_line + start, "block", block.lang)
        )
    return commands


def _segments(text: str, path: str, line: int, source: str, lang: str) -> list[DocCommand]:
    tokenized = tokenize(text)
    out: list[DocCommand] = []
    for segment in tokenized.segments:
        argv = normalize_argv(segment)
        if argv:
            out.append(DocCommand(path, line, text, tuple(argv), source, lang))
    return out


def _python_claims(doc: ParsedMarkdown) -> list[PythonVersionClaim]:
    claims: list[PythonVersionClaim] = []
    for prose in doc.prose:
        text = prose.text.replace("`", "").replace("*", "")
        seen: set[str] = set()
        for pattern in _PYTHON_CLAIMS:
            for match in pattern.finditer(text):
                version = match.group(1)
                if version not in seen:
                    seen.add(version)
                    claims.append(
                        PythonVersionClaim(doc.path, prose.line, match.group(0).strip(), version)
                    )
    for link in doc.links:
        badge = _BADGE_PYTHON.search(link.destination)
        if badge:
            claims.append(PythonVersionClaim(doc.path, link.line, badge.group(0), badge.group(1)))
    return claims


def _snippet_reference(doc: ParsedMarkdown, block: CodeBlock) -> str | None:
    """Find the config file a snippet claims to describe, from its context."""
    match = _CONFIG_FILE_TOKEN.search(block.info)
    if match:
        return match.group(1)
    if block.lines:
        first = block.lines[0].strip()
        if first.startswith(("#", "//", ";")):
            match = _CONFIG_FILE_TOKEN.search(first)
            if match:
                return match.group(1)
    context: list[str] = []
    idx = block.fence_line - 2  # zero-based index of the line before the fence
    while idx >= 0 and len(context) < 3:
        text = doc.lines[idx].strip()
        if text:
            context.append(text)
        elif context:
            break
        idx -= 1
    for text in context:  # closest line first
        matches = _CONFIG_FILE_TOKEN.findall(text.replace("`", ""))
        if matches:
            return str(matches[-1])
    return None


def analyze_document(doc: ParsedMarkdown) -> ParsedDoc:
    """Extract commands, Python-version claims and config snippets from ``doc``."""
    parsed = ParsedDoc(path=doc.path, markdown=doc)
    for block in doc.code_blocks:
        if block.lang in SHELL_LANGS or block.lang in ("", "text", "txt", "plain"):
            parsed.commands.extend(_block_commands(block, doc.path))
        fmt = CONFIG_LANGS.get(block.lang)
        if fmt and block.lines:
            parsed.snippets.append(
                ConfigSnippet(
                    file=doc.path,
                    line=block.first_content_line,
                    lang=block.lang,
                    fmt=fmt,
                    text="\n".join(block.lines),
                    referenced_file=_snippet_reference(doc, block),
                )
            )
    for span in doc.code_spans:
        first = span.text.split(None, 1)[0] if span.text.strip() else ""
        if first in KNOWN_EXECUTABLES and (" " in span.text.strip() or first in ("pytest", "tox")):
            parsed.commands.extend(_segments(span.text, doc.path, span.line, "inline", ""))
    parsed.python_claims = _python_claims(doc)
    return parsed
