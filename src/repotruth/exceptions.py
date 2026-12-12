"""Exception hierarchy for RepoTruth.

Every exception raised deliberately by RepoTruth derives from
:class:`RepoTruthError` and carries the process exit code the CLI should use.
"""


class RepoTruthError(Exception):
    """Base class for all expected RepoTruth failures."""

    exit_code: int = 3


class ConfigError(RepoTruthError):
    """The configuration file or a configuration value is invalid."""

    exit_code = 2


class ScanError(RepoTruthError):
    """The repository could not be scanned (missing root, resource limit hit)."""


class PathSecurityError(RepoTruthError):
    """A path escaped, or attempted to escape, the authorised repository root."""


class FileTooLargeError(RepoTruthError):
    """A file exceeds the configured size limit and was not read."""

    def __init__(self, path: str, size: int, limit: int) -> None:
        super().__init__(f"{path}: {size} bytes exceeds the limit of {limit} bytes")
        self.path = path
        self.size = size
        self.limit = limit


class UnreadableFileError(RepoTruthError):
    """A file could not be read (binary content, permissions, not a regular file)."""


class ParseError(RepoTruthError):
    """A file's syntax is invalid. ``line`` is 1-based when known."""

    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.line = line


class CommandRefusedError(RepoTruthError):
    """A command was refused by the command-verification safety policy."""


class ProviderError(RepoTruthError):
    """An optional AI provider failed."""


class ProviderUnavailableError(ProviderError):
    """The requested AI provider is not implemented or not configured."""


class ReportWriteError(RepoTruthError):
    """A report could not be written to disk."""
