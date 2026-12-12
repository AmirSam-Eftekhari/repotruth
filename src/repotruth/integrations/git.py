"""Read basic Git metadata directly from the ``.git`` directory.

Design note: the specification lists GitPython. RepoTruth treats scanned
repositories as untrusted, and GitPython delegates to the ``git`` executable,
which honours repository-controlled configuration (for example
``core.fsmonitor``) and can run attacker-chosen programs. Reading the few
plain files we need (``HEAD``, loose refs, ``packed-refs``) gives branch and
commit without executing anything. See ``docs/architecture.md``.
"""

import re
from pathlib import Path

from repotruth.models.report import GitInfo

_MAX_BYTES = 4096
_SHA = re.compile(r"^[0-9a-f]{40}([0-9a-f]{24})?$")
_REF = re.compile(r"^ref:\s*(refs/[A-Za-z0-9._/-]+)\s*$")


def _read_small(path: Path) -> str | None:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        with path.open("rb") as handle:
            return handle.read(_MAX_BYTES).decode("utf-8", errors="replace").strip()
    except OSError:
        return None


def _resolve_gitdir(root: Path) -> tuple[Path, bool] | None:
    dotgit = root / ".git"
    if dotgit.is_symlink():
        return None
    if dotgit.is_dir():
        return dotgit, False
    text = _read_small(dotgit)
    if text is None or not text.startswith("gitdir:"):
        return None
    target = Path(text[len("gitdir:") :].strip())
    if not target.is_absolute():
        target = root / target
    target = target.resolve()
    # A genuine linked worktree lives in <main>/.git/worktrees/<name> and has a
    # back-reference file naming this worktree's .git file. Anything else is
    # refused so a hostile ".git" file cannot make us read arbitrary locations.
    if target.parent.name != "worktrees":
        return None
    backref = _read_small(target / "gitdir")
    if backref is None or Path(backref).resolve() != dotgit.resolve():
        return None
    return target, True


def _lookup_ref(gitdir: Path, ref: str) -> str | None:
    value = _read_small(gitdir / ref)
    if value and _SHA.match(value):
        return value
    common = _read_small(gitdir / "commondir")
    search_dirs = [gitdir]
    if common:
        search_dirs.append((gitdir / common).resolve())
    for base in search_dirs:
        value = _read_small(base / ref)
        if value and _SHA.match(value):
            return value
        packed = base / "packed-refs"
        try:
            if packed.is_file() and not packed.is_symlink():
                with packed.open("rb") as handle:
                    for raw in handle.read(2_000_000).decode("utf-8", "replace").splitlines():
                        if raw.endswith(f" {ref}") and _SHA.match(raw.split(" ", 1)[0]):
                            return raw.split(" ", 1)[0]
        except OSError:
            continue
    return None


def read_git_metadata(root: Path) -> GitInfo | None:
    """Return branch/commit for ``root`` or ``None`` when it is not a Git repository."""
    resolved = _resolve_gitdir(root)
    if resolved is None:
        return None
    gitdir, is_worktree = resolved
    head = _read_small(gitdir / "HEAD")
    if head is None:
        return GitInfo(worktree=is_worktree)
    match = _REF.match(head)
    if match:
        ref = match.group(1)
        branch = ref.removeprefix("refs/heads/") if ref.startswith("refs/heads/") else ref
        return GitInfo(branch=branch, commit=_lookup_ref(gitdir, ref), worktree=is_worktree)
    if _SHA.match(head):
        return GitInfo(commit=head, detached=True, worktree=is_worktree)
    return GitInfo(worktree=is_worktree)
