import json
import re
from pathlib import Path

import pytest

from repotruth.exceptions import ReportWriteError
from repotruth.models import AuditReport
from repotruth.reporters import render_html, render_json, report_json_schema, write_report_file

FILES = {
    "README.md": "# Demo\n[bad](nope.md) `src/zzz.py`\n```bash\npip install -r requirements.txt\n```\n",
    "app.py": "",
}


def test_json_roundtrips_and_validates(audit) -> None:  # type: ignore[no-untyped-def]
    report = audit(FILES)
    data = json.loads(render_json(report))
    assert data["schema_version"] == "1.0"
    assert AuditReport.model_validate(data) == report
    for key in (
        "id",
        "rule_id",
        "severity",
        "status",
        "title",
        "explanation",
        "file",
        "line",
        "expected",
        "observed",
        "evidence",
        "remediation",
        "confidence",
        "reproducibility",
    ):
        assert all(key in f for f in data["findings"])
    assert render_json(report) == render_json(report)


def test_committed_schema_matches_models() -> None:
    committed = Path(__file__).parents[2] / "src/repotruth/schemas/report-1.0.json"
    assert json.loads(committed.read_text(encoding="utf-8")) == json.loads(
        json.dumps(report_json_schema(), sort_keys=True)
    ), "regenerate with: python -m repotruth.reporters.json_report (see docs/output-schema.md)"


def test_json_has_only_declared_properties(audit) -> None:  # type: ignore[no-untyped-def]
    data = json.loads(render_json(audit(FILES)))
    schema = report_json_schema()
    assert set(data) <= set(schema["properties"])
    finding_props = set(schema["$defs"]["Finding"]["properties"])
    assert all(set(f) <= finding_props for f in data["findings"])


def test_html_is_offline_and_structured(audit) -> None:  # type: ignore[no-untyped-def]
    html = render_html(audit(FILES))
    assert html.startswith("<!DOCTYPE html>")
    assert not re.search(r"(?:src|href)\s*=\s*[\"']https?://", html)
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    for section in ("Rule breakdown", "File breakdown", "Scan metadata", 'id="q"', "<details"):
        assert section in html
    assert "viewport" in html and "@media" in html


def test_html_escapes_hostile_repository_content(audit) -> None:  # type: ignore[no-untyped-def]
    payload = 'docs/<b>"><svg/onload=alert(1)>.md'
    report = audit({"README.md": f"[x]({payload}) and [y](other/<script>alert(2)</script>.md)\n"})
    titles = " ".join(f.title for f in report.findings)
    assert "<svg/onload" in titles and "<script>alert(2)" in titles  # payload reached findings
    html = render_html(report)
    assert "<svg/onload" not in html and "<script>alert(2)" not in html
    assert "&lt;svg/onload=alert(1)&gt;" in html and "&lt;script&gt;alert(2)" in html
    assert 'data-search="' in html and '"><svg' not in html
    assert html.count("<script") == 1  # only the shipped script block


def test_html_escapes_in_filenames_and_metadata(audit, make_repo) -> None:  # type: ignore[no-untyped-def]
    filename = "R&D <b>.md"
    if __import__("os").name == "nt":
        filename = "R&D ampersand.md"
    report = audit({filename: "[x](missing.md)\n"})
    html = render_html(report)
    if __import__("os").name == "nt":
        assert "R&amp;D ampersand.md" in html
        assert "R&D ampersand.md" not in html
    else:
        assert "R&amp;D &lt;b&gt;.md" in html
        assert "R&D <b>.md" not in html


def test_write_report_file_atomic_and_errors(tmp_path: Path, audit) -> None:  # type: ignore[no-untyped-def]
    report = audit(FILES)
    out = write_report_file(report, "json", tmp_path / "reports")
    assert out.name == "report.json" and json.loads(out.read_text(encoding="utf-8"))
    assert not list((tmp_path / "reports").glob(".repotruth-*"))
    html = write_report_file(report, "html", tmp_path / "reports")
    assert html.read_text(encoding="utf-8").startswith("<!DOCTYPE")
    with pytest.raises(ReportWriteError):
        write_report_file(report, "pdf", tmp_path)
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(ReportWriteError):
        write_report_file(report, "json", blocker / "sub")


def test_unicode_paths_round_trip(audit) -> None:  # type: ignore[no-untyped-def]
    report = audit({"文档/说明.md": "[x](缺失.md)\n"})
    assert any(f.file == "文档/说明.md" for f in report.findings)
    assert "文档/说明.md" in render_json(report)
    assert "文档/说明.md" in render_html(report)
