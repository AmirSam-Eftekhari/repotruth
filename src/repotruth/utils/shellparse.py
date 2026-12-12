"""Conservative shell-command tokenisation (never executes anything).

Used to read commands out of documentation and by the command-verification
policy. Parsing is purely lexical: ``$(...)``, backticks and variable
expansion are *detected* but never evaluated.
"""

import re
import shlex
from dataclasses import dataclass, field

_OPERATOR_CHARS = frozenset("();<>|&")
_SUBSTITUTION = re.compile(r"\$\(|`|\$\{|<\(|>\(")
_ENV_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=.*")
_PYTHON_EXE = re.compile(r"^(?:python(?:3(?:\.\d+)*)?|py)(?:\.exe)?$", re.IGNORECASE)
_PIP_EXE = re.compile(r"^pip(?:\d+(?:\.\d+)*)?(?:\.exe)?$", re.IGNORECASE)
_PY_LAUNCHER_VERSION = re.compile(r"^-\d+(?:\.\d+)?(?:-\d+)?$")


@dataclass(frozen=True, slots=True)
class TokenizedCommand:
    """Result of tokenising one command line."""

    raw: str
    tokens: tuple[str, ...]
    segments: tuple[tuple[str, ...], ...]
    operators: tuple[str, ...]
    has_substitution: bool
    error: str | None = None
    redirects: bool = field(default=False)


def tokenize(line: str) -> TokenizedCommand:
    """Tokenise ``line`` into segments separated by shell operators."""
    has_sub = bool(_SUBSTITUTION.search(line))
    try:
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = tuple(lexer)
    except ValueError as exc:
        return TokenizedCommand(line, (), (), (), has_sub, error=str(exc))

    segments: list[tuple[str, ...]] = []
    operators: list[str] = []
    redirects = False
    current: list[str] = []
    for tok in tokens:
        if tok and all(ch in _OPERATOR_CHARS for ch in tok):
            operators.append(tok)
            if "<" in tok or ">" in tok:
                redirects = True
            if current:
                segments.append(tuple(current))
                current = []
        else:
            current.append(tok)
    if current:
        segments.append(tuple(current))
    return TokenizedCommand(
        line, tokens, tuple(segments), tuple(operators), has_sub, redirects=redirects
    )


def normalize_argv(argv: tuple[str, ...] | list[str]) -> list[str]:
    """Normalise a segment so equivalent invocations compare equal.

    * leading ``VAR=value`` assignments, ``sudo`` and ``env`` are dropped;
    * ``python3.12`` / ``py -3.12`` become ``python``;
    * ``python -m pip`` / ``uv pip`` / ``pip3`` become ``pip``.
    """
    args = list(argv)
    while args and (_ENV_ASSIGN.fullmatch(args[0]) or args[0] in {"sudo", "env"}):
        args.pop(0)
    if not args:
        return []
    exe = args[0].replace("\\", "/").rsplit("/", 1)[-1]
    if _PYTHON_EXE.match(exe):
        rest = args[1:]
        if exe.lower().startswith("py") and not exe.lower().startswith("python"):
            while rest and _PY_LAUNCHER_VERSION.match(rest[0]):
                rest = rest[1:]
        if rest[:2] == ["-m", "pip"]:
            return ["pip", *rest[2:]]
        return ["python", *rest]
    if _PIP_EXE.match(exe):
        return ["pip", *args[1:]]
    if exe == "uv" and args[1:2] == ["pip"]:
        return ["pip", *args[2:]]
    return [exe, *args[1:]]
