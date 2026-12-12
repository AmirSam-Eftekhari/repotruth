"""Collect project facts (manifests and configuration files) from the index."""

import re
from dataclasses import dataclass, field
from typing import Any

from repotruth.exceptions import FileTooLargeError, ParseError, UnreadableFileError
from repotruth.parsers import (
    ParsedRequirements,
    PyProject,
    SetupCfg,
    SetupPy,
    detect_format,
    flatten_keys,
    parse_config,
    parse_pyproject,
    parse_requirements,
    parse_setup_cfg,
    parse_setup_py,
)
from repotruth.parsers.types import DeclaredRequirement, ManifestBase
from repotruth.scanner import RepoIndex, SafeReader
from repotruth.utils.text import posix_dirname

#: Directories (relative to the repository root) searched for requirement files.
REQUIREMENT_DIRS = frozenset({"", "requirements", "requirement", "reqs", "docs", "ci", "tools"})
_REQUIREMENTS_NAME = re.compile(
    r"^(?:.*[-_.])?requirements?(?:[-_.].*)?\.(?:txt|in)$", re.IGNORECASE
)
_SKIP_CONFIG_NAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "composer.lock"})
MAX_MANIFESTS = 200
MAX_CONFIG_FILES = 300


@dataclass(frozen=True, slots=True)
class AnalysisIssue:
    """A file that could not be fully analysed."""

    file: str
    kind: str  # "syntax" | "too_large" | "unreadable" | "structure"
    message: str
    line: int | None = None


@dataclass(frozen=True, slots=True)
class ConfigFile:
    path: str
    fmt: str
    keys: frozenset[str]


@dataclass
class ProjectFacts:
    """Everything statically known about the project's packaging and configuration."""

    requirements: list[ParsedRequirements] = field(default_factory=list)
    pyprojects: list[PyProject] = field(default_factory=list)
    setup_cfgs: list[SetupCfg] = field(default_factory=list)
    setup_pys: list[SetupPy] = field(default_factory=list)
    config_files: dict[str, ConfigFile] = field(default_factory=dict)
    issues: list[AnalysisIssue] = field(default_factory=list)
    has_python_sources: bool = False

    @property
    def manifests(self) -> list[ManifestBase]:
        return [*self.pyprojects, *self.setup_cfgs, *self.setup_pys]

    @property
    def project_name(self) -> str | None:
        for manifest in self.manifests:
            if manifest.name:
                return manifest.name
        return None

    def declared_dependencies(self) -> list[DeclaredRequirement]:
        """Every dependency declaration, including requirements-file entries."""
        deps: list[DeclaredRequirement] = []
        for manifest in self.manifests:
            deps.extend(manifest.dependencies)
        for req_file in self.requirements:
            for entry in req_file.entries:
                if entry.kind == "requirement":
                    deps.append(
                        DeclaredRequirement(
                            entry.raw,
                            req_file.path,
                            "requirements",
                            entry.line,
                            requirement=entry.requirement,
                            error=entry.error,
                        )
                    )
        return deps

    @property
    def has_packaging_metadata(self) -> bool:
        return bool(self.pyprojects or self.setup_cfgs or self.setup_pys)

    @property
    def manifest_count(self) -> int:
        return len(self.requirements) + len(self.manifests)


def _is_requirements_file(rel: str) -> bool:
    return posix_dirname(rel) in REQUIREMENT_DIRS and bool(
        _REQUIREMENTS_NAME.match(rel.rsplit("/", 1)[-1])
    )


def _read(reader: SafeReader, rel: str, issues: list[AnalysisIssue]) -> str | None:
    try:
        return reader.read_text(rel)
    except FileTooLargeError as exc:
        issues.append(AnalysisIssue(rel, "too_large", str(exc)))
    except UnreadableFileError as exc:
        issues.append(AnalysisIssue(rel, "unreadable", str(exc)))
    return None


def _structure_issues(facts: ProjectFacts, manifest: ManifestBase) -> None:
    for problem in manifest.problems:
        facts.issues.append(
            AnalysisIssue(manifest.path, "structure", problem.message, problem.line)
        )


def _config_candidates(index: RepoIndex, extra: set[str]) -> list[str]:
    out: list[str] = []
    for rel in sorted(index.files):
        name = rel.rsplit("/", 1)[-1]
        if name in _SKIP_CONFIG_NAMES or name.endswith(".lock"):
            continue
        if detect_format(rel) is None:
            continue
        directory = posix_dirname(rel)
        if (
            directory == ""
            or directory == ".github/workflows"
            or rel in extra
            or (directory == ".github" and name.endswith((".yml", ".yaml")))
        ):
            out.append(rel)
    return out[:MAX_CONFIG_FILES]


def analyze_project(
    index: RepoIndex, reader: SafeReader, referenced_config_paths: set[str] | None = None
) -> ProjectFacts:
    """Parse manifests and configuration files. Never installs or executes anything."""
    facts = ProjectFacts()
    facts.has_python_sources = any(rel.endswith(".py") for rel in index.files)

    for rel in sorted(index.files):
        if len(facts.requirements) + len(facts.manifests) >= MAX_MANIFESTS:
            break
        directory = posix_dirname(rel)
        name = rel.rsplit("/", 1)[-1]
        if _is_requirements_file(rel):
            text = _read(reader, rel, facts.issues)
            if text is not None:
                facts.requirements.append(parse_requirements(text, rel))
            continue
        if directory != "" or name not in ("pyproject.toml", "setup.cfg", "setup.py"):
            continue
        text = _read(reader, rel, facts.issues)
        if text is None:
            continue
        try:
            if name == "pyproject.toml":
                facts.pyprojects.append(parse_pyproject(text, rel))
                _structure_issues(facts, facts.pyprojects[-1])
            elif name == "setup.cfg":
                facts.setup_cfgs.append(parse_setup_cfg(text, rel))
            else:
                facts.setup_pys.append(parse_setup_py(text, rel))
        except ParseError as exc:
            facts.issues.append(AnalysisIssue(rel, "syntax", exc.message, exc.line))

    failed = {i.file for i in facts.issues}
    for rel in _config_candidates(index, referenced_config_paths or set()):
        if rel in failed or rel in facts.config_files:
            continue
        fmt = detect_format(rel)
        if fmt is None:
            continue
        text = _read(reader, rel, facts.issues)
        if text is None:
            continue
        try:
            data: Any = parse_config(text, fmt)
        except ParseError as exc:
            facts.issues.append(AnalysisIssue(rel, "syntax", exc.message, exc.line))
            continue
        facts.config_files[rel] = ConfigFile(rel, fmt, frozenset(flatten_keys(data)))
    return facts
