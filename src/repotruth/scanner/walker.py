"""Bounded, deterministic repository traversal."""

import os
import stat
from collections.abc import Callable
from pathlib import Path

import pathspec

from repotruth.config import Config
from repotruth.exceptions import RepoTruthError, ScanError
from repotruth.models.report import SkippedEntry
from repotruth.scanner.ignore import IgnoreMatcher
from repotruth.scanner.index import IndexedFile, RepoIndex
from repotruth.security.files import decode_text, read_bytes_limited
from repotruth.utils.text import nfc, split_lines

_GITIGNORE_MAX_BYTES = 1_000_000
ProgressFn = Callable[[str, int, int | None], None]


def _read_gitignore(path: Path) -> list[str] | None:
    try:
        return split_lines(
            decode_text(read_bytes_limited(path, _GITIGNORE_MAX_BYTES), ".gitignore")
        )
    except RepoTruthError:  # unreadable ignore files do not abort a scan; caller reports it
        return None


def _is_link_like(entry: os.DirEntry[str]) -> bool:
    if entry.is_symlink():
        return True
    is_junction = getattr(entry, "is_junction", None)
    return bool(is_junction()) if callable(is_junction) else False


def scan_repository(root: Path, config: Config, progress: ProgressFn | None = None) -> RepoIndex:
    """Walk ``root`` and build a :class:`RepoIndex`.

    * Never leaves ``root``: symlinks are recorded but not followed unless
      ``scanner.follow_symlinks`` is set, and even then targets outside the root
      are refused.
    * Entries are visited in sorted order so results are deterministic.
    * Aborts with :class:`ScanError` if ``audit.max_files`` is exceeded rather
      than silently truncating.
    """
    if not root.is_dir():
        raise ScanError(f"not a directory: {root}")
    real_root = Path(os.path.realpath(root))
    exclude_spec = pathspec.GitIgnoreSpec.from_lines(config.all_excludes)
    index = RepoIndex(
        root=real_root,
        matcher=IgnoreMatcher(),
        respect_gitignore=config.scanner.respect_gitignore,
    )
    max_files = config.audit.max_files
    follow = config.scanner.follow_symlinks
    visited_real_dirs: set[str] = {str(real_root)}

    def skip(rel: str, reason: str) -> None:
        index.skipped.append(SkippedEntry(path=rel, reason=reason))

    stack: list[tuple[Path, str]] = [(real_root, "")]
    while stack:
        directory, rel_dir = stack.pop()
        if config.scanner.respect_gitignore:
            gi = directory / ".gitignore"
            if gi.is_file() and not gi.is_symlink():
                lines = _read_gitignore(gi)
                if lines is None:
                    skip(nfc(f"{rel_dir}/.gitignore".lstrip("/")), "unreadable .gitignore")
                else:
                    index.matcher.add(rel_dir, lines)
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            skip(rel_dir or ".", f"cannot list directory ({exc.strerror or exc})")
            continue

        subdirs: list[tuple[Path, str]] = []
        for entry in entries:
            name = nfc(entry.name)
            rel = f"{rel_dir}/{name}" if rel_dir else name
            if entry.name == ".git":
                index.has_git_dir = True
                continue

            link_like = _is_link_like(entry)
            if link_like:
                if not follow:
                    index.symlinks.add(rel)
                    skip(rel, "symlink not followed")
                    continue
                target = Path(os.path.realpath(entry.path))
                try:
                    target.relative_to(real_root)
                except ValueError:
                    index.symlinks.add(rel)
                    skip(rel, "symlink target is outside the repository root")
                    continue

            try:
                is_dir = entry.is_dir(follow_symlinks=follow)
                is_file = entry.is_file(follow_symlinks=follow)
            except OSError as exc:
                skip(rel, f"cannot stat ({exc.strerror or exc})")
                continue

            if is_dir:
                if exclude_spec.match_file(rel + "/"):
                    index.excluded_dirs.add(rel)
                    continue
                if config.scanner.respect_gitignore and index.matcher.decide(rel, True):
                    index.ignored_dirs.add(rel)
                    continue
                if link_like:
                    real = os.path.realpath(entry.path)
                    if real in visited_real_dirs:
                        index.symlinks.add(rel)
                        skip(rel, "symlink loop or duplicate directory")
                        continue
                    visited_real_dirs.add(real)
                index.dirs.add(rel)
                subdirs.append((Path(entry.path), rel))
            elif is_file:
                if exclude_spec.match_file(rel):
                    continue
                if config.scanner.respect_gitignore and index.matcher.decide(rel, False):
                    continue
                try:
                    size = entry.stat(follow_symlinks=follow).st_size
                except OSError as exc:
                    skip(rel, f"cannot stat ({exc.strerror or exc})")
                    continue
                index.files[rel] = IndexedFile(rel=rel, abs_path=Path(entry.path), size=size)
                if len(index.files) > max_files:
                    raise ScanError(
                        f"repository has more than {max_files} files; raise audit.max_files "
                        "or exclude generated directories"
                    )
                if progress is not None and len(index.files) % 500 == 0:
                    progress("scanning", len(index.files), None)
            else:
                mode = entry.stat(follow_symlinks=False).st_mode
                kind = "special file" if not stat.S_ISREG(mode) else "unknown entry"
                skip(rel, f"{kind} (not a regular file or directory)")
        # push in reverse so the stack pops in sorted order
        stack.extend(reversed(subdirs))

    index.finalize()
    return index
