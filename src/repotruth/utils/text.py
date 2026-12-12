"""Text helpers shared by parsers and reporters."""

import re
import unicodedata

_LINE_SPLIT = re.compile(r"\r\n|\r|\n")


def split_lines(text: str) -> list[str]:
    """Split on ``\\n``, ``\\r\\n`` and ``\\r`` only, so line numbers match editors.

    ``str.splitlines`` also splits on form feeds and Unicode separators, which
    would shift reported line numbers.
    """
    return _LINE_SPLIT.split(text)


def truncate(text: str, limit: int = 300) -> str:
    """Truncate ``text`` to ``limit`` characters, marking the cut."""
    if len(text) <= limit:
        return text
    return text[: max(limit - 1, 0)] + "…"


def nfc(text: str) -> str:
    """Normalise to NFC so macOS (NFD) and other file systems compare equal."""
    return unicodedata.normalize("NFC", text)


def posix_dirname(rel: str) -> str:
    """Directory part of a repository-relative POSIX path ('' for the root)."""
    head, _, _ = rel.rpartition("/")
    return head


def posix_join(base: str, name: str) -> str:
    """Join two repository-relative POSIX path fragments."""
    return f"{base}/{name}" if base else name
