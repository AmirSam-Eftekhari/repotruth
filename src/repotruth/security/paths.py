"""Path normalisation and containment checks.

Documentation controls the strings we resolve, so every reference is treated
as hostile: it is decoded, normalised lexically, and only then looked up in
the scanner's index. Anything that would leave the repository root is
reported, never followed.
"""

import os
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from urllib.parse import unquote

from repotruth.exceptions import PathSecurityError
from repotruth.utils.text import nfc

_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


class DestinationKind(StrEnum):
    EXTERNAL = "external"  # http:, mailto:, ...
    ANCHOR = "anchor"  # '#section'
    PATH = "path"  # relative or repo-root-relative path
    OS_ABSOLUTE = "os_absolute"  # /etc/x on the *host* is never resolved; see Destination
    INVALID = "invalid"
    EMPTY = "empty"


@dataclass(frozen=True, slots=True)
class Destination:
    """A link destination split into a safe path part and a fragment."""

    kind: DestinationKind
    path: str = ""
    fragment: str = ""
    root_relative: bool = False


def classify_destination(raw: str) -> Destination:
    """Classify a Markdown link destination without touching the file system."""
    dest = raw.strip()
    if dest.startswith("<") and dest.endswith(">"):
        dest = dest[1:-1].strip()
    if not dest:
        return Destination(DestinationKind.EMPTY)
    if _WINDOWS_DRIVE.match(dest):
        return Destination(DestinationKind.OS_ABSOLUTE, path=dest)
    scheme = _SCHEME.match(dest)
    if scheme:
        return Destination(DestinationKind.EXTERNAL, path=dest)
    if dest.startswith("//"):
        return Destination(DestinationKind.EXTERNAL, path=dest)

    path_part, _, fragment = dest.partition("#")
    path_part = path_part.partition("?")[0]
    path_part = unquote(path_part)
    fragment = unquote(fragment)
    if _CONTROL.search(path_part):
        return Destination(DestinationKind.INVALID, path=dest)
    if not path_part:
        if fragment:
            return Destination(DestinationKind.ANCHOR, fragment=fragment)
        return Destination(DestinationKind.EMPTY)
    path_part = nfc(path_part.replace("\\", "/"))
    root_relative = path_part.startswith("/")
    return Destination(
        DestinationKind.PATH,
        path=path_part.lstrip("/") if root_relative else path_part,
        fragment=fragment,
        root_relative=root_relative,
    )


@dataclass(frozen=True, slots=True)
class ResolvedPath:
    """Result of lexically resolving a reference against a base directory."""

    rel: str | None
    escapes_root: bool


def resolve_reference(base_dir: str, ref: str, *, root_relative: bool = False) -> ResolvedPath:
    """Resolve ``ref`` against ``base_dir`` (both repository-relative POSIX).

    ``..`` segments are collapsed lexically. If they would climb above the
    repository root, ``escapes_root`` is True and ``rel`` is None.
    """
    parts: list[str] = []

    # Resolve the base directory first; it must also remain inside the root.
    if not root_relative:
        for segment in base_dir.split("/"):
            if segment in ("", "."):
                continue
            if segment == "..":
                if not parts:
                    return ResolvedPath(None, True)
                parts.pop()
            else:
                parts.append(segment)

    # Then resolve the reference against the validated base.
    for segment in ref.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if not parts:
                return ResolvedPath(None, True)
            parts.pop()
        else:
            parts.append(segment)

    return ResolvedPath("/".join(parts), False)


def is_within(root: Path, candidate: Path) -> bool:
    """True if ``candidate`` (after resolving symlinks) is inside ``root``."""
    real_root = Path(os.path.realpath(root))
    real_candidate = Path(os.path.realpath(candidate))
    try:
        real_candidate.relative_to(real_root)
    except ValueError:
        return False
    return True


def safe_join(root: Path, rel: str) -> Path:
    """Join ``rel`` onto ``root``, raising if the result escapes ``root``."""
    if not rel or PurePosixPath(rel).is_absolute() or _WINDOWS_DRIVE.match(rel) or "\x00" in rel:
        raise PathSecurityError(f"unsafe relative path: {rel!r}")
    if ".." in PurePosixPath(rel.replace("\\", "/")).parts:
        raise PathSecurityError(f"path traversal in {rel!r}")
    candidate = root.joinpath(*rel.split("/"))
    if not is_within(root, candidate):
        raise PathSecurityError(f"{rel!r} resolves outside the repository root")
    return candidate
