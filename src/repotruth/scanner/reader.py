"""Reads only files that the scanner indexed, within the configured size limit."""

from dataclasses import dataclass
from pathlib import Path

from repotruth.exceptions import FileTooLargeError, PathSecurityError, UnreadableFileError
from repotruth.scanner.index import RepoIndex
from repotruth.security.files import decode_text, read_bytes_limited
from repotruth.utils.text import nfc


@dataclass(frozen=True, slots=True)
class ReadFailure:
    """A file that could not be read; surfaced as a finding rather than swallowed."""

    path: str
    reason: str
    kind: str  # "too_large" | "unreadable"


class SafeReader:
    """Reads indexed files only.

    Because paths must be present in the :class:`RepoIndex`, a path taken from
    documentation can never cause a read outside the repository root.
    """

    def __init__(self, index: RepoIndex, max_bytes: int, *, follow_symlinks: bool = False) -> None:
        self._index = index
        self._max_bytes = max_bytes
        self._follow = follow_symlinks
        self._cache: dict[str, str] = {}
        self.failures: dict[str, ReadFailure] = {}

    @property
    def root(self) -> Path:
        return self._index.root

    def read_text(self, rel: str) -> str:
        """Return the decoded text of ``rel``.

        Raises :class:`PathSecurityError` if ``rel`` is not an indexed file,
        :class:`FileTooLargeError` / :class:`UnreadableFileError` on read problems.
        Failures are remembered in :attr:`failures`.
        """
        rel = nfc(rel)
        cached = self._cache.get(rel)
        if cached is not None:
            return cached
        entry = self._index.files.get(rel)
        if entry is None:
            raise PathSecurityError(f"refusing to read {rel!r}: not an indexed repository file")
        try:
            data = read_bytes_limited(entry.abs_path, self._max_bytes, follow_symlinks=self._follow)
            text = decode_text(data, rel)
        except FileTooLargeError as exc:
            self.failures[rel] = ReadFailure(rel, str(exc), "too_large")
            raise
        except UnreadableFileError as exc:
            self.failures[rel] = ReadFailure(rel, str(exc), "unreadable")
            raise
        self._cache[rel] = text
        return text
