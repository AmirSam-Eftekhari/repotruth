"""Rich terminal reporter (requires the ``rich`` runtime dependency)."""

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from repotruth.models.findings import Status
from repotruth.models.report import AuditReport

_STYLE = {
    Status.ERROR: "bold red",
    Status.CONTRADICTED: "red",
    Status.WARNING: "yellow",
    Status.UNVERIFIABLE: "blue",
    Status.VERIFIED: "green",
    Status.NOT_APPLICABLE: "dim",
}


def render_terminal(report: AuditReport, console: Console, *, verbose: bool = False) -> None:
    """Print a human-readable report. VERIFIED findings are shown only when ``verbose``."""
    summary = report.summary
    meta = report.metadata
    console.print(f"[bold]RepoTruth[/bold] {report.tool.version} — {escape(meta.root)}")
    console.print(
        f"{meta.stats.files_indexed} files, {meta.stats.markdown_documents} documents, "
        f"{meta.stats.manifests_parsed} manifests scanned in {meta.duration_seconds}s"
    )

    shown = [f for f in report.findings if verbose or f.status is not Status.VERIFIED]
    if shown:
        table = Table(show_lines=False, expand=True)
        for col in ("Status", "Sev", "Rule", "Location", "Finding"):
            table.add_column(col, overflow="fold")
        for f in shown:
            location = f"{f.file}:{f.line}" if f.file and f.line else (f.file or "-")
            table.add_row(
                f"[{_STYLE[f.status]}]{f.status.value}[/]",
                f.severity.value,
                f.rule_id,
                escape(location),
                escape(f.title),
            )
        console.print(table)
        if verbose:
            for f in shown:
                console.print(f"\n[bold]{f.id}[/bold] {escape(f.title)}")
                console.print(f"  expected: {escape(f.expected)}")
                console.print(f"  observed: {escape(f.observed)}")
                for ev in f.evidence:
                    where = (
                        f" {ev.file}:{ev.line}"
                        if ev.file and ev.line
                        else (f" {ev.file}" if ev.file else "")
                    )
                    console.print(f"  [{ev.kind.value}]{escape(where)} {escape(ev.note)}")
                    if ev.excerpt:
                        console.print(f"      {escape(ev.excerpt)}")
                if f.remediation:
                    console.print(f"  fix: {escape(f.remediation)}")
                for ai in f.ai_notes:
                    console.print(f"  [{ai.label}] {escape(ai.text)}")
    else:
        console.print("[green]No findings.[/green]")

    for note in meta.notes:
        console.print(f"[dim]note: {escape(note)}[/dim]")
    for outcome in report.rules:
        if outcome.status == "error":
            console.print(
                f"[red]rule {outcome.rule_id} failed internally: {escape(outcome.error or '')}[/red]"
            )
    verdict = "[green]PASSED[/green]" if summary.passed else "[red]FAILED[/red]"
    counts = ", ".join(f"{k}={v}" for k, v in summary.by_status.items() if v)
    console.print(
        f"{verdict} — {summary.failing_findings} failing of {summary.total_findings} ({counts or 'none'})"
    )
