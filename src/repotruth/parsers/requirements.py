"""Parser for pip ``requirements*.txt`` files (never installs anything)."""

import re
from dataclasses import dataclass, field
from typing import Literal

from packaging.requirements import InvalidRequirement, Requirement

from repotruth.utils.text import split_lines

EntryKind = Literal["requirement", "include", "constraint", "editable", "path", "url", "option"]

_COMMENT = re.compile(r"(^|\s)#.*$")
_TRAILING_OPTIONS = re.compile(r"\s--[A-Za-z][\w-]*")
_LOCAL_PATH = re.compile(r"^(?:\.{1,2}(?:[/\\]|$)|/|~|[A-Za-z]:[\\/]|file:)")
_ARCHIVE = re.compile(r"\.(?:whl|tar\.gz|tgz|zip)$", re.IGNORECASE)
_OPTION_WITH_VALUE = re.compile(
    r"^(?P<flag>-r|-c|-e|--requirement|--constraint|--editable)(?:=|\s*)(?P<value>.*)$"
)


@dataclass(frozen=True, slots=True)
class RequirementLine:
    """One logical line of a requirements file."""

    line: int
    raw: str
    kind: EntryKind
    requirement: Requirement | None = None
    target: str | None = None
    error: str | None = None


@dataclass
class ParsedRequirements:
    path: str
    entries: list[RequirementLine] = field(default_factory=list)

    @property
    def requirements(self) -> list[RequirementLine]:
        return [e for e in self.entries if e.kind == "requirement" and e.requirement is not None]


def _logical_lines(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    buffer = ""
    start = 0
    for idx, physical in enumerate(split_lines(text)):
        if not buffer:
            start = idx + 1
        stripped = physical.rstrip()
        if stripped.endswith("\\") and not stripped.lstrip().startswith("#"):
            buffer += stripped[:-1] + " "
            continue
        buffer += physical
        out.append((start, buffer))
        buffer = ""
    if buffer:
        out.append((start, buffer))
    return out


def parse_requirements(text: str, path: str) -> ParsedRequirements:
    """Parse requirements file ``text``; invalid entries are kept with ``error`` set."""
    parsed = ParsedRequirements(path=path)
    for line_no, logical in _logical_lines(text):
        content = _COMMENT.sub("", logical).strip()
        if not content:
            continue
        opt = _OPTION_WITH_VALUE.match(content)
        if opt:
            flag, value = opt.group("flag"), opt.group("value").strip().strip("\"'")
            kind: EntryKind
            if flag in ("-r", "--requirement"):
                kind = "include"
            elif flag in ("-c", "--constraint"):
                kind = "constraint"
            else:
                kind = "editable"
            if value:
                parsed.entries.append(RequirementLine(line_no, content, kind, target=value))
            else:
                parsed.entries.append(
                    RequirementLine(line_no, content, kind, error=f"{flag} requires a value")
                )
            continue
        if content.startswith("-"):
            parsed.entries.append(RequirementLine(line_no, content, "option"))
            continue
        spec = _TRAILING_OPTIONS.split(content, maxsplit=1)[0].strip()
        if _LOCAL_PATH.match(spec) or (_ARCHIVE.search(spec) and "://" not in spec):
            parsed.entries.append(RequirementLine(line_no, content, "path", target=spec))
            continue
        if "://" in spec and " @ " not in spec and "@" not in spec.split("://", 1)[0]:
            parsed.entries.append(RequirementLine(line_no, content, "url", target=spec))
            continue
        try:
            req = Requirement(spec)
        except InvalidRequirement as exc:
            parsed.entries.append(RequirementLine(line_no, content, "requirement", error=str(exc)))
            continue
        if req.url and req.url.startswith("file:"):
            parsed.entries.append(
                RequirementLine(line_no, content, "requirement", requirement=req, target=req.url)
            )
        else:
            parsed.entries.append(RequirementLine(line_no, content, "requirement", requirement=req))
    return parsed
