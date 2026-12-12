"""Typer command-line interface. All behaviour lives in :mod:`repotruth.service`."""

import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer

from repotruth import service
from repotruth.exceptions import ConfigError, RepoTruthError

app = typer.Typer(
    name="repotruth",
    help="Check whether your documentation agrees with your code.",
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(help="Inspect available rules.", no_args_is_help=True)
config_app = typer.Typer(help="Manage configuration.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(config_app, name="config")


class OutputFormat(StrEnum):
    terminal = "terminal"
    json = "json"
    html = "html"


def _progress_factory(quiet: bool):  # type: ignore[no-untyped-def]
    """Return (context manager, callback) showing a status line on stderr when interactive."""
    if quiet or not sys.stderr.isatty():
        from contextlib import nullcontext

        return nullcontext(), None
    from rich.console import Console

    status = Console(stderr=True).status("starting…")

    def callback(stage: str, done: int, total: int | None) -> None:
        suffix = f" {done}/{total}" if total else (f" {done}" if done else "")
        status.update(f"{stage}{suffix}")

    return status, callback


@app.command()
def audit(
    path: Annotated[Path, typer.Argument(help="Repository directory to audit.")] = Path(),
    format: Annotated[
        list[OutputFormat] | None,
        typer.Option("--format", "-f", help="Output format; repeatable (terminal, json, html)."),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Directory for json/html report files.")
    ] = None,
    strict: Annotated[
        bool, typer.Option("--strict", help="Treat WARNING findings as failures.")
    ] = False,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Suppress terminal output and progress.")
    ] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show evidence and VERIFIED findings.")
    ] = False,
    config: Annotated[
        Path | None, typer.Option("--config", help="Path to a repotruth.toml (trusted).")
    ] = None,
    only: Annotated[
        list[str] | None, typer.Option("--only", help="Run only this rule ID; repeatable.")
    ] = None,
    skip: Annotated[
        list[str] | None, typer.Option("--skip", help="Skip this rule ID; repeatable.")
    ] = None,
    discover_root: Annotated[
        bool, typer.Option("--discover-root", help="Use the nearest ancestor containing .git.")
    ] = False,
) -> None:
    """Audit a repository's documentation against its contents."""
    ctx, callback = _progress_factory(quiet)
    options = service.AuditOptions(
        path=path,
        formats=[f.value for f in format or []],
        output=output,
        strict=strict,
        quiet=quiet,
        verbose=verbose,
        config_path=config,
        only=only or [],
        skip=skip or [],
        discover_root=discover_root,
    )
    try:
        with ctx:
            code = service.run_audit_command(options, progress=callback)
    except KeyboardInterrupt:
        typer.echo("interrupted", err=True)
        raise typer.Exit(service.EXIT_INTERRUPTED) from None
    raise typer.Exit(code)


@app.command("verify-commands")
def verify_commands_cmd(
    path: Annotated[Path, typer.Argument(help="Repository directory.")] = Path(),
    execute: Annotated[
        bool, typer.Option("--execute", help="Actually run SAFE commands (default: dry run).")
    ] = False,
    allow_code_execution: Annotated[
        bool,
        typer.Option(
            "--allow-code-execution",
            help="Also run commands that execute repository code (tests, scripts).",
        ),
    ] = False,
    timeout: Annotated[
        float, typer.Option("--timeout", help="Per-command timeout in seconds.")
    ] = 30.0,
    format: Annotated[list[OutputFormat] | None, typer.Option("--format", "-f")] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q")] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
    config: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """Opt-in: classify documented commands and optionally run the safe ones in a temp copy."""
    ctx, callback = _progress_factory(quiet)
    try:
        with ctx:
            code = service.run_verify_command(
                path,
                execute=execute,
                allow_code_execution=allow_code_execution,
                timeout=timeout,
                formats=[f.value for f in format or []],
                output=output,
                config_path=config,
                quiet=quiet,
                verbose=verbose,
                progress=callback,
            )
    except KeyboardInterrupt:
        typer.echo("interrupted", err=True)
        raise typer.Exit(service.EXIT_INTERRUPTED) from None
    raise typer.Exit(code)


@rules_app.command("list")
def rules_list() -> None:
    """List all rules."""
    typer.echo(service.rules_list_text(), nl=False)


@rules_app.command("show")
def rules_show(rule_id: Annotated[str, typer.Argument(help="Rule ID, e.g. RT001.")]) -> None:
    """Show the full description of one rule."""
    text = service.rule_show_text(rule_id)
    if text is None:
        typer.echo(f"error: unknown rule '{rule_id}'", err=True)
        raise typer.Exit(service.EXIT_USAGE)
    typer.echo(text, nl=False)


@config_app.command("init")
def config_init(
    path: Annotated[Path, typer.Argument(help="Directory to create repotruth.toml in.")] = Path(),
    force: Annotated[bool, typer.Option("--force", help="Overwrite an existing file.")] = False,
) -> None:
    """Write a commented default configuration file."""
    try:
        target = service.config_init(path, force)
    except RepoTruthError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from None
    typer.echo(f"created {target}")


@config_app.command("validate")
def config_validate(
    path: Annotated[Path, typer.Argument(help="Repository directory or config file.")] = Path(),
) -> None:
    """Validate a configuration file."""
    from repotruth.config import load_config

    try:
        if path.is_file():
            load_config(path.parent, explicit=path)
        else:
            loaded = load_config(path)
            if loaded.source is None:
                typer.echo("no repotruth.toml found; defaults are valid")
                return
    except ConfigError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(exc.exit_code) from None
    typer.echo("configuration is valid")


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(service.version_text())


if __name__ == "__main__":  # pragma: no cover
    app()
