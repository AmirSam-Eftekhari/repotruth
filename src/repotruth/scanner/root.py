"""Repository root resolution."""

import os
from pathlib import Path

from repotruth.exceptions import ScanError


def resolve_root(path: Path, discover: bool = False) -> Path:
    """Return the authorised repository root for ``path``.

    By default the given directory *is* the root, so nothing outside it is ever
    inspected. With ``discover=True`` the nearest ancestor containing ``.git``
    (a directory or a worktree file) becomes the root; if none exists the given
    directory is used.
    """
    try:
        resolved = Path(os.path.realpath(path))
    except (OSError, ValueError) as exc:
        raise ScanError(f"cannot resolve path {path}: {exc}") from exc
    if not resolved.exists():
        raise ScanError(f"path does not exist: {path}")
    if not resolved.is_dir():
        raise ScanError(f"path is not a directory: {path}")
    if not discover:
        return resolved
    for candidate in (resolved, *resolved.parents):
        if (candidate / ".git").exists():
            return candidate
    return resolved
