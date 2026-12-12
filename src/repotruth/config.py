"""Configuration models, loading and validation.

A basic scan never needs a configuration file. When ``repotruth.toml`` exists
in the scanned repository it is treated as *untrusted*: it may tune scanning
but cannot enable AI features or direct report output outside the repository.
A file passed explicitly with ``--config`` is trusted.
"""

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

import pathspec
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from repotruth.exceptions import ConfigError, FileTooLargeError, UnreadableFileError
from repotruth.models.findings import Severity
from repotruth.security.files import decode_text, read_bytes_limited

CONFIG_FILENAME = "repotruth.toml"
_MAX_CONFIG_BYTES = 1_000_000
_RULE_ID = re.compile(r"^RTV?\d{3}$")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

#: Paths that are never scanned (gitignore syntax). Extended by ``scanner.exclude``.
DEFAULT_EXCLUDES: tuple[str, ...] = (
    "node_modules/",
    ".venv/",
    "venv/",
    "__pycache__/",
    ".tox/",
    ".nox/",
    ".mypy_cache/",
    ".pytest_cache/",
    ".ruff_cache/",
    ".hypothesis/",
    "*.egg-info/",
    ".repotruth/",
)

#: Markdown files that are not treated as documentation by default.
DEFAULT_DOCS_EXCLUDE: tuple[str, ...] = (
    "CHANGELOG*",
    "CHANGES*",
    "HISTORY*",
    "NEWS*",
    "LICENSE*",
)

RULE_GROUPS: tuple[str, ...] = (
    "broken_internal_links",
    "missing_referenced_files",
    "dependency_consistency",
    "configuration_consistency",
    "python_version_consistency",
    "command_consistency",
    "project_metadata_consistency",
    "obsolete_references",
)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _validate_patterns(patterns: list[str], field_name: str) -> list[str]:
    for pattern in patterns:
        if not pattern.strip() or "\x00" in pattern:
            raise ValueError(f"{field_name}: empty or invalid pattern {pattern!r}")
        try:
            pathspec.GitIgnoreSpec.from_lines([pattern])
        except Exception as exc:  # pathspec raises several error types
            raise ValueError(f"{field_name}: invalid pattern {pattern!r}: {exc}") from exc
    return patterns


class ProjectConfig(_Strict):
    name: str | None = None


class AuditConfig(_Strict):
    strict: bool = False
    max_file_size_mb: float = Field(default=10.0, gt=0, le=1024)
    max_files: int = Field(default=200_000, ge=1, le=10_000_000)
    max_markdown_files: int = Field(default=2_000, ge=1, le=100_000)

    @property
    def max_file_bytes(self) -> int:
        return int(self.max_file_size_mb * 1024 * 1024)


class ScannerConfig(_Strict):
    follow_symlinks: bool = False
    respect_gitignore: bool = True
    discover_root: bool = False
    exclude: list[str] = Field(default_factory=list)
    docs_include: list[str] = Field(default_factory=lambda: ["*.md", "*.markdown"])
    docs_exclude: list[str] = Field(default_factory=lambda: list(DEFAULT_DOCS_EXCLUDE))

    @field_validator("exclude", "docs_include", "docs_exclude")
    @classmethod
    def _patterns(cls, value: list[str], info: Any) -> list[str]:
        return _validate_patterns(value, str(info.field_name))


class ReportConfig(_Strict):
    formats: list[Literal["terminal", "json", "html"]] = Field(
        default_factory=lambda: ["terminal"],  # type: ignore[arg-type]
        min_length=1,
    )
    output_dir: str = ".repotruth"

    @field_validator("formats")
    @classmethod
    def _unique(cls, value: list[str]) -> list[str]:
        if len(set(value)) != len(value):
            raise ValueError("formats must not contain duplicates")
        return value

    @field_validator("output_dir")
    @classmethod
    def _output_dir(cls, value: str) -> str:
        if not value.strip() or "\x00" in value:
            raise ValueError("output_dir must be a non-empty path")
        return value


class RuleOverride(_Strict):
    """Per-rule settings, written as ``[rules.RT002]``."""

    enabled: bool | None = None
    severity: Severity | None = None
    ignore_paths: list[str] = Field(default_factory=list)
    ignore_subjects: list[str] = Field(default_factory=list)

    @field_validator("ignore_paths", "ignore_subjects")
    @classmethod
    def _patterns(cls, value: list[str], info: Any) -> list[str]:
        for pattern in value:
            if not pattern or "\x00" in pattern:
                raise ValueError(f"{info.field_name}: empty or invalid pattern")
        return value


class RulesConfig(_Strict):
    """Rule switches: group flags, an explicit ``disable`` list and per-rule overrides."""

    broken_internal_links: bool = True
    missing_referenced_files: bool = True
    dependency_consistency: bool = True
    configuration_consistency: bool = True
    python_version_consistency: bool = True
    command_consistency: bool = True
    project_metadata_consistency: bool = True
    obsolete_references: bool = True
    disable: list[str] = Field(default_factory=list)
    overrides: dict[str, RuleOverride] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _collect_rule_tables(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        data = dict(data)
        overrides = dict(data.get("overrides", {}))
        for key in [k for k in data if isinstance(k, str) and _RULE_ID.match(k)]:
            overrides[key] = data.pop(key)
        if overrides:
            data["overrides"] = overrides
        return data

    @field_validator("disable")
    @classmethod
    def _valid_ids(cls, value: list[str]) -> list[str]:
        for rule_id in value:
            if not _RULE_ID.match(rule_id):
                raise ValueError(f"invalid rule id {rule_id!r} (expected e.g. RT001)")
        return value

    @field_validator("overrides")
    @classmethod
    def _valid_override_ids(cls, value: dict[str, RuleOverride]) -> dict[str, RuleOverride]:
        for rule_id in value:
            if not _RULE_ID.match(rule_id):
                raise ValueError(f"invalid rule id {rule_id!r} (expected e.g. RT001)")
        return value

    def is_enabled(self, rule_id: str, group: str) -> bool:
        """Precedence: per-rule ``enabled`` > ``disable`` list > group flag."""
        override = self.overrides.get(rule_id)
        if override is not None and override.enabled is not None:
            return override.enabled
        if rule_id in self.disable:
            return False
        return bool(getattr(self, group, True))


class AiConfig(_Strict):
    """Optional AI settings. Secrets are never stored here, only an env var *name*."""

    enabled: bool = False
    provider: Literal["none", "openai-compatible", "anthropic", "ollama"] = "none"
    model: str | None = None
    base_url: str | None = None
    api_key_env: str | None = None
    timeout_seconds: float = Field(default=30.0, gt=0, le=600)

    @model_validator(mode="before")
    @classmethod
    def _no_inline_secrets(cls, data: Any) -> Any:
        if isinstance(data, dict) and any(k in data for k in ("api_key", "key", "token")):
            raise ValueError(
                "secrets must not be stored in configuration; use 'api_key_env' to name "
                "an environment variable instead"
            )
        return data

    @field_validator("api_key_env")
    @classmethod
    def _env_name(cls, value: str | None) -> str | None:
        if value is not None and not _ENV_NAME.match(value):
            raise ValueError("api_key_env must be an environment variable name")
        return value

    @model_validator(mode="after")
    def _enabled_needs_provider(self) -> "AiConfig":
        if self.enabled and self.provider == "none":
            raise ValueError("ai.enabled is true but ai.provider is 'none'")
        return self


class Config(_Strict):
    """Complete, validated RepoTruth configuration."""

    project: ProjectConfig = Field(default_factory=ProjectConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)
    scanner: ScannerConfig = Field(default_factory=ScannerConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    rules: RulesConfig = Field(default_factory=RulesConfig)
    ai: AiConfig = Field(default_factory=AiConfig)

    @property
    def all_excludes(self) -> list[str]:
        return [*DEFAULT_EXCLUDES, *self.scanner.exclude]


@dataclass(frozen=True)
class LoadedConfig:
    """A configuration plus where it came from and any trust restrictions applied."""

    config: Config
    source: Path | None
    trusted: bool
    notes: list[str] = field(default_factory=list)


def _format_validation_error(exc: ValidationError, source: str) -> str:
    lines = [f"invalid configuration in {source}:"]
    for err in exc.errors():
        loc = ".".join(str(p) for p in err["loc"]) or "(root)"
        lines.append(f"  - {loc}: {err['msg']}")
    return "\n".join(lines)


def parse_config_text(text: str, source: str = "<config>") -> Config:
    """Parse and validate TOML configuration text."""
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{source}: invalid TOML: {exc}") from exc
    except RecursionError as exc:
        raise ConfigError(f"{source}: configuration is nested too deeply") from exc
    try:
        return Config.model_validate(raw)
    except ValidationError as exc:
        raise ConfigError(_format_validation_error(exc, source)) from exc


def _read_config_file(path: Path) -> str:
    try:
        return decode_text(read_bytes_limited(path, _MAX_CONFIG_BYTES), path.name)
    except (FileTooLargeError, UnreadableFileError) as exc:
        raise ConfigError(f"cannot read configuration {path}: {exc}") from exc


def default_config() -> Config:
    """The configuration used when no file is present."""
    return Config()


def load_config(root: Path, explicit: Path | None = None) -> LoadedConfig:
    """Load configuration for a scan of ``root``.

    ``explicit`` (from ``--config``) is trusted. Otherwise ``root/repotruth.toml``
    is used if present but treated as untrusted (see module docstring).
    """
    if explicit is not None:
        if not explicit.is_file():
            raise ConfigError(f"configuration file not found: {explicit}")
        config = parse_config_text(_read_config_file(explicit), str(explicit))
        return LoadedConfig(config, explicit, trusted=True)

    candidate = root / CONFIG_FILENAME
    if candidate.is_symlink() or not candidate.is_file():
        return LoadedConfig(default_config(), None, trusted=True)

    config = parse_config_text(_read_config_file(candidate), str(candidate))
    notes: list[str] = []
    if config.ai.enabled:
        config = config.model_copy(update={"ai": AiConfig()})
        notes.append(
            f"{CONFIG_FILENAME} found inside the scanned repository tried to enable AI; "
            "ignored because repository-supplied configuration is untrusted. "
            "Pass --config explicitly to enable it."
        )
    out = Path(config.report.output_dir)
    if out.is_absolute() or ".." in out.parts:
        raise ConfigError(
            f"{candidate}: report.output_dir must be a relative path inside the working "
            "directory when the configuration comes from the scanned repository"
        )
    return LoadedConfig(config, candidate, trusted=False, notes=notes)


DEFAULT_CONFIG_TOML = """\
# RepoTruth configuration. Every key is optional; defaults are shown.

[project]
# name = "my-project"

[audit]
strict = false            # treat WARNING findings as failures (exit code 1)
max_file_size_mb = 10     # files larger than this are skipped and reported
max_files = 200000        # abort the scan if the repository has more files

[scanner]
follow_symlinks = false   # symlinks are never followed unless this is true
respect_gitignore = true
discover_root = false     # walk up from the given path to the nearest .git
# exclude = ["vendor/"]   # extra gitignore-style patterns to skip entirely

[report]
formats = ["terminal"]    # any of: "terminal", "json", "html"
output_dir = ".repotruth"

[rules]
broken_internal_links = true
missing_referenced_files = true
dependency_consistency = true
configuration_consistency = true
python_version_consistency = true
command_consistency = true
project_metadata_consistency = true
obsolete_references = true
# disable = ["RT015"]

# Per-rule overrides:
# [rules.RT002]
# severity = "LOW"
# ignore_paths = ["docs/legacy/*.md"]
# ignore_subjects = ["config/local.yaml"]

[ai]
enabled = false
provider = "none"
"""
