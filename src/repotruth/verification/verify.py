"""Opt-in command verification: plan, authorise, execute, report."""

import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from repotruth.analyzers.context import AuditContext
from repotruth.audit import assemble_report, build_context
from repotruth.config import Config
from repotruth.evidence import build_finding, observed
from repotruth.exceptions import CommandRefusedError
from repotruth.models.findings import Confidence, Finding, Severity, Status
from repotruth.models.report import AuditReport, RuleOutcome
from repotruth.models.rules import RuleMeta
from repotruth.security.redact import redact_text
from repotruth.utils.text import truncate
from repotruth.verification.commands import Risk, VerifiableCommand, collect_commands
from repotruth.verification.runner import copy_workspace, resolve_executable, run_command

VERIFICATION_RULE = RuleMeta(
    id="RTV001",
    name="documented-command-execution",
    group="command_consistency",
    description=(
        "Runs documented commands that pass the safety policy inside a temporary copy of the "
        "repository and reports whether they succeed. Opt-in only; never part of 'audit'."
    ),
    severity=Severity.MEDIUM,
    applies_to=("*.md",),
    evidence_requirements="The documented command line plus the captured, redacted process output.",
    remediation="Fix the documented command or the environment it needs.",
    version="1.0.0",
    execution="command",
)

DISCLOSURE = (
    "Commands ran inside a temporary copy of the repository with a scrubbed environment, a "
    "timeout and an output limit. This is not an OS sandbox: processes run with your user "
    "privileges and may access the network. Dependencies were not installed, so failures can "
    "come from a missing environment rather than from the documentation."
)


def _finding(cmd: VerifiableCommand, **kw: object) -> Finding:
    return build_finding(
        VERIFICATION_RULE,
        file=cmd.file,
        line=cmd.line,
        subject=cmd.raw,
        **kw,  # type: ignore[arg-type]
    )


def _not_run(cmd: VerifiableCommand, why: str) -> Finding:
    return _finding(
        cmd,
        status=Status.UNVERIFIABLE,
        severity=Severity.INFO,
        title=f"Command not executed: {truncate(cmd.raw, 80)}",
        explanation=why,
        expected="Command executes successfully",
        observed_text="Not executed",
        evidence=[observed("Documented command", cmd.file, cmd.line, cmd.raw)],
        confidence=Confidence.HIGH,
    )


def _execute(cmd: VerifiableCommand, ctx: AuditContext, timeout: float, max_output: int) -> Finding:
    with tempfile.TemporaryDirectory(prefix="repotruth-") as tmp:
        work = Path(tmp) / "repo"
        home = Path(tmp) / "home"
        work.mkdir()
        home.mkdir()
        copy_workspace(ctx.index, work)
        try:
            argv = [resolve_executable(cmd.argv[0], work), *cmd.argv[1:]]
        except CommandRefusedError as exc:
            return _not_run(cmd, str(exc))
        result = run_command(argv, work, home, timeout=timeout, max_output_bytes=max_output)

    cmd_ev = observed("Documented command", cmd.file, cmd.line, cmd.raw)
    if result.spawn_error:
        return _finding(
            cmd,
            status=Status.ERROR,
            title=f"Command could not be started: {truncate(cmd.raw, 80)}",
            explanation=result.spawn_error,
            expected="Process starts",
            observed_text=result.spawn_error,
            evidence=[cmd_ev],
        )
    tail = redact_text((result.stderr or result.stdout).strip())[-700:]
    out_ev = observed(
        f"Captured output (exit {result.exit_code}, {result.duration_seconds}s"
        f"{', truncated' if result.truncated else ''}); process output, not repository content",
        excerpt=tail or "(no output)",
    )
    if result.timed_out:
        return _finding(
            cmd,
            status=Status.CONTRADICTED,
            title=f"Command timed out after {timeout:g}s: {truncate(cmd.raw, 60)}",
            explanation="The process was killed. " + DISCLOSURE,
            expected="Command finishes within the timeout",
            observed_text="Timed out",
            evidence=[cmd_ev, out_ev],
            confidence=Confidence.LOW,
        )
    if result.exit_code == 0:
        return _finding(
            cmd,
            status=Status.VERIFIED,
            title=f"Command succeeded: {truncate(cmd.raw, 80)}",
            explanation="Exit code 0 in the controlled environment. " + DISCLOSURE,
            expected="Exit code 0",
            observed_text="Exit code 0",
            evidence=[cmd_ev, out_ev],
        )
    return _finding(
        cmd,
        status=Status.CONTRADICTED,
        title=f"Command failed (exit {result.exit_code}): {truncate(cmd.raw, 60)}",
        explanation="The documented command did not succeed. " + DISCLOSURE,
        expected="Exit code 0",
        observed_text=f"Exit code {result.exit_code}",
        evidence=[cmd_ev, out_ev],
        confidence=Confidence.LOW,
    )


def verify_commands(
    path: Path,
    config: Config,
    *,
    execute: bool = False,
    allow_code_execution: bool = False,
    timeout: float = 30.0,
    max_output_bytes: int = 20_000,
    progress: Callable[[str, int, int | None], None] | None = None,
    config_source: Path | None = None,
) -> AuditReport:
    """Plan (and optionally run) documented commands.

    Without ``execute`` this is a dry run that only classifies. ``SAFE`` commands
    need ``execute``; ``CODE_EXECUTION`` commands additionally need
    ``allow_code_execution``; ``BLOCKED`` commands are never run.
    """
    started = time.monotonic()
    started_at = datetime.now(UTC).isoformat(timespec="seconds")
    ctx = build_context(path, config, progress)
    commands = collect_commands(ctx)
    findings: list[Finding] = []
    for i, cmd in enumerate(commands):
        if progress is not None:
            progress("verifying commands", i + 1, len(commands))
        ctx.count("commands_classified")
        if cmd.risk is Risk.BLOCKED:
            findings.append(_not_run(cmd, f"Refused by the safety policy: {cmd.reason}."))
        elif not execute:
            findings.append(
                _not_run(
                    cmd, f"Dry run ({cmd.risk.value}): {cmd.reason}. Pass --execute to run it."
                )
            )
        elif cmd.risk is Risk.CODE_EXECUTION and not allow_code_execution:
            findings.append(
                _not_run(
                    cmd,
                    f"{cmd.reason}. Running it executes repository code; "
                    "pass --allow-code-execution to authorise that.",
                )
            )
        else:
            ctx.count("commands_executed")
            findings.append(_execute(cmd, ctx, timeout, max_output_bytes))
    ctx.note(DISCLOSURE if execute else "Dry run: no command was executed.")
    findings.sort(key=lambda f: f.sort_key)
    outcome = RuleOutcome(
        rule_id=VERIFICATION_RULE.id,
        name=VERIFICATION_RULE.name,
        version=VERIFICATION_RULE.version,
        status="ran",
        findings=len(findings),
    )
    return assemble_report(
        ctx,
        findings,
        [outcome],
        started=started,
        started_at=started_at,
        config_source=config_source,
    )
