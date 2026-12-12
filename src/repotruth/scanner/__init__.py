"""Repository discovery: root resolution, traversal, indexing and safe reads."""

from repotruth.scanner.index import IndexedFile, PathLookup, PathState, RepoIndex
from repotruth.scanner.reader import ReadFailure, SafeReader
from repotruth.scanner.root import resolve_root
from repotruth.scanner.walker import scan_repository

__all__ = [
    "IndexedFile",
    "PathLookup",
    "PathState",
    "ReadFailure",
    "RepoIndex",
    "SafeReader",
    "resolve_root",
    "scan_repository",
]
