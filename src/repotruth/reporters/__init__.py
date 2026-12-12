"""Report writers: JSON and HTML (terminal output lives in ``reporters.terminal``)."""

import contextlib
import os
import tempfile
from pathlib import Path

from repotruth.exceptions import ReportWriteError
from repotruth.models.report import AuditReport
from repotruth.reporters.html_report import render_html
from repotruth.reporters.json_report import render_json, report_json_schema

__all__ = ["render_html", "render_json", "report_json_schema", "write_report_file"]


def write_report_file(report: AuditReport, fmt: str, output_dir: Path) -> Path:
    """Write the ``json`` or ``html`` report into ``output_dir`` atomically; return its path."""
    renderers = {"json": ("report.json", render_json), "html": ("report.html", render_html)}
    if fmt not in renderers:
        raise ReportWriteError(f"unsupported file format: {fmt}")
    name, render = renderers[fmt]
    content = render(report)
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        target = output_dir / name
        fd, tmp = tempfile.mkstemp(dir=output_dir, prefix=".repotruth-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
            Path(tmp).replace(target)
        except BaseException:
            with contextlib.suppress(OSError):
                Path(tmp).unlink()
            raise
    except OSError as exc:
        raise ReportWriteError(f"cannot write {fmt} report to {output_dir}: {exc}") from exc
    return target
