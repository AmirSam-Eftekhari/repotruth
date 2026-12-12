"""Value types shared by the manifest parsers."""

import re
from dataclasses import dataclass, field

from packaging.requirements import InvalidRequirement, Requirement

from repotruth.utils.text import split_lines


@dataclass(frozen=True, slots=True)
class DeclaredRequirement:
    """A dependency declared in a manifest (any format)."""

    raw: str
    file: str
    group: str  # "main", "optional:<extra>", "group:<name>", "build", "requirements"
    line: int | None = None
    requirement: Requirement | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class EntryPoint:
    name: str
    target: str  # "package.module:callable"
    file: str
    line: int | None = None


@dataclass(frozen=True, slots=True)
class PythonRequirement:
    """A declared supported-Python constraint."""

    specifier: str
    file: str
    source: str  # "requires-python" | "python_requires"
    line: int | None = None


@dataclass
class ManifestProblem:
    """A structural problem inside an otherwise parseable manifest."""

    message: str
    line: int | None = None


@dataclass
class ManifestBase:
    """Fields every parsed manifest provides."""

    path: str
    name: str | None = None
    python_requires: PythonRequirement | None = None
    dependencies: list[DeclaredRequirement] = field(default_factory=list)
    extras: set[str] = field(default_factory=set)
    #: Extras could not be determined (for example a dynamic setup.py).
    extras_unknown: bool = False
    entry_points: list[EntryPoint] = field(default_factory=list)
    classifiers: list[str] = field(default_factory=list)
    problems: list[ManifestProblem] = field(default_factory=list)


def make_declared(raw: str, file: str, group: str, line: int | None) -> DeclaredRequirement:
    """Parse ``raw`` as a PEP 508 requirement, recording the error if invalid."""
    try:
        return DeclaredRequirement(raw, file, group, line, requirement=Requirement(raw))
    except InvalidRequirement as exc:
        return DeclaredRequirement(raw, file, group, line, error=str(exc))


def find_line(text: str, needle: str) -> int | None:
    """1-based number of the first line containing ``needle`` (best-effort)."""
    if not needle:
        return None
    for idx, line in enumerate(split_lines(text)):
        if needle in line:
            return idx + 1
    return None


def find_key_line(text: str, key: str) -> int | None:
    """1-based number of the first line that assigns ``key`` (``key = ...``), best-effort."""
    pattern = re.compile(rf"^\s*[\"']?{re.escape(key)}[\"']?\s*=")
    for idx, line in enumerate(split_lines(text)):
        if pattern.match(line):
            return idx + 1
    return None
