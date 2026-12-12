"""Bounded, symlink-aware file reading."""

import os
import stat
from pathlib import Path

from repotruth.exceptions import FileTooLargeError, UnreadableFileError

_BINARY_SNIFF_BYTES = 8192


def read_bytes_limited(path: Path, max_bytes: int, *, follow_symlinks: bool = False) -> bytes:
    """Read at most ``max_bytes`` from a *regular* file.

    Raises :class:`FileTooLargeError` if the file is larger and
    :class:`UnreadableFileError` for non-regular files, refused symlinks or I/O
    errors. The file is opened with ``O_NOFOLLOW`` and ``O_NONBLOCK`` where the
    platform offers them, so a path swapped for a symlink or FIFO after
    scanning cannot redirect or hang the read.
    """
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if not follow_symlinks:
        flags |= getattr(os, "O_NOFOLLOW", 0)
    flags |= getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise UnreadableFileError(f"{path.name}: cannot open ({exc.strerror or exc})") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise UnreadableFileError(f"{path.name}: not a regular file")
        if info.st_size > max_bytes:
            raise FileTooLargeError(path.name, info.st_size, max_bytes)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(max_bytes + 1)
    except OSError as exc:
        raise UnreadableFileError(f"{path.name}: read failed ({exc.strerror or exc})") from exc
    finally:
        os.close(fd)
    if len(data) > max_bytes:
        raise FileTooLargeError(path.name, len(data), max_bytes)
    return data


def decode_text(data: bytes, name: str = "file") -> str:
    """Decode UTF-8 (BOM tolerated). Binary content raises ``UnreadableFileError``."""
    if b"\x00" in data[:_BINARY_SNIFF_BYTES]:
        raise UnreadableFileError(f"{name}: appears to be binary")
    return data.decode("utf-8-sig", errors="replace")
