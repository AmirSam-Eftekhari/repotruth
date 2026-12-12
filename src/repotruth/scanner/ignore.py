"""Hierarchical ``.gitignore`` matching.

Implements the common subset of git semantics: patterns from every
``.gitignore`` on the path to a file are applied outermost-first (the last
matching pattern wins, so ``!`` re-includes work within one file and nested
files override parents), and a file inside an ignored directory stays ignored.
``.git/info/exclude`` and the user's global ignore file are deliberately not
consulted so results do not depend on the machine.
"""

from pathspec import GitIgnoreSpec


class IgnoreMatcher:
    """Collects ignore specs per directory and answers ignore queries."""

    def __init__(self, root_lines: list[str] | None = None) -> None:
        self._specs: dict[str, GitIgnoreSpec] = {}
        if root_lines:
            self.add("", root_lines)

    def add(self, directory: str, lines: list[str]) -> None:
        """Register the lines of the ``.gitignore`` located in ``directory``."""
        self._specs[directory] = GitIgnoreSpec.from_lines(lines)

    def _decide(self, rel: str, is_dir: bool) -> bool:
        """Decision for the final path segment only, from every applicable spec."""
        ignored = False
        parts = rel.split("/")
        for depth in range(len(parts)):
            base = "/".join(parts[:depth])
            spec = self._specs.get(base)
            if spec is None:
                continue
            sub = "/".join(parts[depth:])
            result = spec.check_file(sub + "/" if is_dir else sub)
            if result.include is not None:
                ignored = result.include
        return ignored

    def decide(self, rel: str, is_dir: bool) -> bool:
        """Whether ``rel`` is ignored, assuming its parent directory is not."""
        return self._decide(rel, is_dir)

    def is_ignored(self, rel: str, is_dir: bool = False) -> bool:
        """Whether ``rel`` or any of its parent directories is ignored."""
        parts = rel.split("/")
        for i in range(1, len(parts) + 1):
            cur = "/".join(parts[:i])
            if self._decide(cur, is_dir if i == len(parts) else True):
                return True
        return False
