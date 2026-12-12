"""Command implementations behind the CLI.

Kept free of Typer so behaviour (exit codes, output routing) is testable
without it. ``rich`` is imported lazily, only for terminal output.
"""

import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TextIO

from repotruth import __version__
from repotruth.audit import run_audit
from repotruth.config import CONFIG_FILENAME, DEFAULT_CONFIG_TOML, Config, load_config
from repotruth.exceptions import ConfigError, RepoTruthError
from repotruth.integrations.ai import annotate_report, get_provider
from repotruth.models.report import AuditReport
from repotruth.reporters import render_json, write_report_file
from repotruth.rules import all_rules, get_rule
from repotruth.verification import VERIFICATION_RULE, verify_commands

#: Documented exit codes (see docs/cli.md).
EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_ERROR = 3
EXIT_INTERRUPTED = 130

ProgressFn = Callable[[str, int, int | None], None]


@dataclass
class AuditOptions:
    path: Path = Path()
    formats: Sequence[str] = ()
    output: Path | None = None
    strict: bool = False
    quiet: bool = False
    verbose: bool = False
    config_path: Path | None = None
    only: Sequence[str] = ()
    skip: Sequence[str] = ()
    discover_root: bool = False


@dataclass
class Streams:
    out: TextIO = field(default_factory=lambda: sys.stdout)
    err: TextIO = field(default_factory=lambda: sys.stderr)


def _apply_cli_overrides(config: Config, options: AuditOptions) -> Config:
    audit = config.audit.model_copy(update={"strict": config.audit.strict or options.strict})
    scanner = config.scanner.model_copy(
        update={"discover_root": config.scanner.discover_root or options.discover_root}
    )
    return config.model_copy(update={"audit": audit, "scanner": scanner})


def _print_terminal(report: AuditReport, streams: Streams, verbose: bool) -> None:
    from rich.console import Console

    from repotruth.reporters.terminal import render_terminal

    render_terminal(report, Console(file=streams.out, highlight=False), verbose=verbose)


def emit_report(
    report: AuditReport,
    formats: Sequence[str],
    output: Path | None,
    default_output_dir: str,
    streams: Streams,
    *,
    quiet: bool,
    verbose: bool,
) -> None:
    """Route ``report`` to stdout / files.

    * ``terminal`` always goes to stdout (suppressed by ``quiet``).
    * ``json`` alone, without ``--output``, is written to stdout for piping.
    * Otherwise ``json`` and ``html`` are written as files into ``--output`` or
      the configured output directory; their paths are announced on stderr.
    """
    wanted = list(dict.fromkeys(formats))
    json_to_stdout = wanted == ["json"] and output is None
    if json_to_stdout:
        streams.out.write(render_json(report))
        return
    if "terminal" in wanted and not quiet:
        _print_terminal(report, streams, verbose)
    directory = output if output is not None else Path(default_output_dir)
    for fmt in ("json", "html"):
        if fmt in wanted:
            path = write_report_file(report, fmt, directory)
            if not quiet:
                streams.err.write(f"wrote {fmt} report: {path}\n")


def exit_code_for(report: AuditReport) -> int:
    if any(o.status == "error" for o in report.rules):
        return EXIT_ERROR
    return EXIT_OK if report.summary.passed else EXIT_FINDINGS


def run_audit_command(
    options: AuditOptions, streams: Streams | None = None, progress: ProgressFn | None = None
) -> int:
    """Execute ``repotruth audit`` and return its exit code."""
    streams = streams or Streams()
    try:
        loaded = load_config(options.path, options.config_path)
        config = _apply_cli_overrides(loaded.config, options)
        report = run_audit(
            options.path,
            config,
            only=[r.upper() for r in options.only],
            skip=[r.upper() for r in options.skip],
            progress=progress,
            config_source=loaded.source,
            notes=loaded.notes,
        )
        provider = get_provider(config.ai)
        if provider is not None:  # pragma: no cover - no provider is implemented yet
            report = annotate_report(report, provider)
        formats = list(options.formats) or list(config.report.formats)
        emit_report(
            report, formats, options.output, config.report.output_dir, streams,
            quiet=options.quiet, verbose=options.verbose,
        )  # fmt: skip
        return exit_code_for(report)
    except RepoTruthError as exc:
        streams.err.write(f"error: {exc}\n")
        return exc.exit_code


def run_verify_command(
    path: Path,
    *,
    execute: bool,
    allow_code_execution: bool,
    timeout: float,
    formats: Sequence[str],
    output: Path | None,
    config_path: Path | None,
    quiet: bool,
    verbose: bool,
    streams: Streams | None = None,
    progress: ProgressFn | None = None,
) -> int:
    """Execute ``repotruth verify-commands``. Exit 1 if an executed command failed."""
    streams = streams or Streams()
    try:
        if timeout <= 0 or timeout > 600:
            raise ConfigError("--timeout must be between 0 and 600 seconds")
        loaded = load_config(path, config_path)
        report = verify_commands(
            path,
            loaded.config,
            execute=execute,
            allow_code_execution=allow_code_execution,
            timeout=timeout,
            progress=progress,
            config_source=loaded.source,
        )
        emit_report(
            report, list(formats) or ["terminal"], output, loaded.config.report.output_dir,
            streams, quiet=quiet, verbose=verbose,
        )  # fmt: skip
        return EXIT_OK if report.summary.passed else EXIT_FINDINGS
    except RepoTruthError as exc:
        streams.err.write(f"error: {exc}\n")
        return exc.exit_code


def rules_list_text() -> str:
    rows = [(r.meta.id, r.meta.severity.value, r.meta.group, r.meta.name) for r in all_rules()]
    rows.append(
        (VERIFICATION_RULE.id, VERIFICATION_RULE.severity.value, "(opt-in)", VERIFICATION_RULE.name)
    )
    return "\n".join(f"{i:<7}{s:<9}{g:<30}{n}" for i, s, g, n in rows) + "\n"


def rule_show_text(rule_id: str) -> str | None:
    rule = get_rule(rule_id)
    meta = rule.meta if rule else (VERIFICATION_RULE if rule_id.upper() == "RTV001" else None)
    if meta is None:
        return None
    return (
        f"{meta.id}  {meta.name}  (version {meta.version})\n"
        f"Group:        {meta.group}\n"
        f"Severity:     {meta.severity.value}\n"
        f"Execution:    {meta.execution}\n"
        f"Applies to:   {', '.join(meta.applies_to)}\n"
        f"Description:  {meta.description}\n"
        f"Evidence:     {meta.evidence_requirements}\n"
        f"Remediation:  {meta.remediation}\n"
    )


def config_init(directory: Path, force: bool) -> Path:
    """Write a commented default ``repotruth.toml``; refuses to overwrite without ``force``."""
    if not directory.is_dir():
        raise ConfigError(f"not a directory: {directory}")
    target = directory / CONFIG_FILENAME
    if target.exists() and not force:
        raise ConfigError(f"{target} already exists (use --force to overwrite)")
    if target.is_symlink():
        raise ConfigError(f"refusing to write through a symlink: {target}")
    target.write_text(DEFAULT_CONFIG_TOML, encoding="utf-8", newline="\n")
    return target


def version_text() -> str:
    return f"repotruth {__version__}"
