"""The repository index: the single source of truth about what exists."""

from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from repotruth.models.report import SkippedEntry
from repotruth.scanner.ignore import IgnoreMatcher
from repotruth.utils.text import nfc


class PathState(StrEnum):
    """What the index knows about a repository-relative path."""

    FILE = "file"
    DIRECTORY = "directory"
    SYMLINK = "symlink"
    IGNORED = "ignored"  # git-ignored: not part of the repository
    EXCLUDED = "excluded"  # excluded by configuration: not inspected
    MISSING = "missing"


@dataclass(frozen=True, slots=True)
class IndexedFile:
    rel: str
    abs_path: Path
    size: int


@dataclass(frozen=True, slots=True)
class PathLookup:
    """Result of :meth:`RepoIndex.lookup`."""

    state: PathState
    #: Same path with different letter case, if one exists (portability hint).
    case_variant: str | None = None

    @property
    def exists(self) -> bool:
        return self.state in (PathState.FILE, PathState.DIRECTORY, PathState.SYMLINK)


@dataclass
class RepoIndex:
    """All files and directories discovered under the repository root."""

    root: Path
    files: dict[str, IndexedFile] = field(default_factory=dict)
    dirs: set[str] = field(default_factory=set)
    symlinks: set[str] = field(default_factory=set)
    ignored_dirs: set[str] = field(default_factory=set)
    excluded_dirs: set[str] = field(default_factory=set)
    skipped: list[SkippedEntry] = field(default_factory=list)
    matcher: IgnoreMatcher = field(default_factory=IgnoreMatcher)
    respect_gitignore: bool = True
    has_git_dir: bool = False
    _lower: dict[str, str] = field(default_factory=dict, repr=False)

    def finalize(self) -> None:
        """Build the case-insensitive lookup table (call once after scanning)."""
        self.files = dict(sorted(self.files.items()))
        lower: dict[str, str] = {}
        for rel in sorted([*self.files, *self.dirs, *self.symlinks]):
            lower.setdefault(rel.casefold(), rel)
        self._lower = lower

    def is_file(self, rel: str) -> bool:
        return nfc(rel) in self.files

    def is_dir(self, rel: str) -> bool:
        rel = nfc(rel).rstrip("/")
        return rel == "" or rel in self.dirs

    def lookup(self, rel: str) -> PathLookup:
        """Classify ``rel`` (case-sensitive, NFC-normalised, no trailing slash needed)."""
        rel = nfc(rel).rstrip("/")
        if rel in ("", "."):
            return PathLookup(PathState.DIRECTORY)
        if rel in self.files:
            return PathLookup(PathState.FILE)
        if rel in self.dirs:
            return PathLookup(PathState.DIRECTORY)
        if rel in self.symlinks:
            return PathLookup(PathState.SYMLINK)
        parts = rel.split("/")
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            if prefix in self.excluded_dirs:
                return PathLookup(PathState.EXCLUDED)
            if prefix in self.ignored_dirs:
                return PathLookup(PathState.IGNORED)
            if prefix in self.symlinks and i < len(parts):
                return PathLookup(PathState.SYMLINK)
        if self.respect_gitignore and self.matcher.is_ignored(rel, is_dir=False):
            return PathLookup(PathState.IGNORED)
        variant = self._lower.get(rel.casefold())
        return PathLookup(PathState.MISSING, case_variant=variant)

    def top_level_names(self) -> set[str]:
        """Names of entries directly under the root."""
        names = {rel.split("/", 1)[0] for rel in self.files}
        names.update(d.split("/", 1)[0] for d in self.dirs)
        names.update(s.split("/", 1)[0] for s in self.symlinks)
        return names

    def files_in(self, directory: str = "") -> list[str]:
        """Files directly inside ``directory``, sorted."""
        prefix = f"{directory}/" if directory else ""
        return sorted(
            rel for rel in self.files if rel.startswith(prefix) and "/" not in rel[len(prefix) :]
        )
