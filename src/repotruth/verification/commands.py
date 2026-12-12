"""Risk classification of documented commands (nothing here executes anything)."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from repotruth.analyzers.context import AuditContext
from repotruth.utils.shellparse import tokenize

_INFO_TOOLS = frozenset({"python", "pip", "pytest", "ruff", "mypy", "black", "flake8", "coverage"})
_INFO_FLAGS = frozenset({"--version", "-V", "--help", "-h"})
_PATH_LIKE_ABSOLUTE = re.compile(r"^(?:/|~|[A-Za-z]:[\\/])")


class Risk(StrEnum):
    """What running a command could do."""

    SAFE = "safe"  # prints version/help of a well-known tool
    CODE_EXECUTION = "code_execution"  # runs repository code (tests, scripts)
    BLOCKED = "blocked"  # never run


@dataclass(frozen=True, slots=True)
class VerifiableCommand:
    file: str
    line: int
    raw: str
    argv: tuple[str, ...]
    risk: Risk
    reason: str


def classify_command(
    raw: str, argv: tuple[str, ...], index_has_file: Callable[[str], bool]
) -> tuple[Risk, str]:
    """Classify one command line. ``index_has_file`` tests repository file existence."""
    tokenized = tokenize(raw)
    if tokenized.error:
        return Risk.BLOCKED, f"cannot be parsed safely ({tokenized.error})"
    if tokenized.operators or len(tokenized.segments) != 1:
        return Risk.BLOCKED, "contains shell operators (chaining, pipes or redirects)"
    if tokenized.has_substitution:
        return Risk.BLOCKED, "contains command or variable substitution"
    if not argv:
        return Risk.BLOCKED, "empty command"
    exe, args = argv[0], list(argv[1:])
    if any(_PATH_LIKE_ABSOLUTE.match(a) or ".." in a.replace("\\", "/").split("/") for a in args):
        return Risk.BLOCKED, "argument points outside the repository"
    if exe not in _INFO_TOOLS:
        return Risk.BLOCKED, f"executable '{exe}' is not on the allow-list"
    if len(args) == 1 and args[0] in _INFO_FLAGS:
        return Risk.SAFE, f"prints {exe} {args[0]} output only"
    if exe == "pip":
        return Risk.BLOCKED, "pip would use the network and run build scripts"
    if exe == "pytest":
        return Risk.CODE_EXECUTION, "runs the repository's test code"
    if exe == "python":
        if args[:2] == ["-m", "pytest"] or args[:2] == ["-m", "unittest"]:
            return Risk.CODE_EXECUTION, "runs the repository's test code"
        if args and args[0].endswith(".py") and index_has_file(args[0]):
            return Risk.CODE_EXECUTION, "runs a repository script"
        return Risk.BLOCKED, "python invocation is not a recognised, repository-local command"
    return Risk.BLOCKED, f"'{exe} {' '.join(args)}' is not a recognised verifiable command"


def collect_commands(ctx: AuditContext) -> list[VerifiableCommand]:
    """Documented command lines from code blocks, classified and de-duplicated."""
    seen: set[tuple[str, ...]] = set()
    out: list[VerifiableCommand] = []
    for doc in ctx.docs:
        for cmd in doc.commands:
            if cmd.source != "block" or cmd.argv in seen:
                continue
            seen.add(cmd.argv)
            risk, reason = classify_command(cmd.raw, cmd.argv, ctx.index.is_file)
            out.append(VerifiableCommand(cmd.file, cmd.line, cmd.raw, cmd.argv, risk, reason))
    return out
