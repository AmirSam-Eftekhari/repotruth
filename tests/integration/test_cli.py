"""CLI tests. Require Typer and Rich (skipped otherwise)."""

import json
from pathlib import Path

import pytest

pytest.importorskip("typer")
pytest.importorskip("rich")
from typer.testing import CliRunner

from repotruth.cli import app

from ..conftest import write_tree

runner = CliRunner()
pytestmark = pytest.mark.needs_typer


def test_version_and_help() -> None:
    assert "repotruth 0.1.0" in runner.invoke(app, ["version"]).stdout
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0 and "audit" in result.stdout
    assert runner.invoke(app, ["audit", "--help"]).exit_code == 0


def test_audit_exit_codes(tmp_path: Path) -> None:
    clean = write_tree(tmp_path / "clean", {"README.md": "# ok\n"})
    bad = write_tree(tmp_path / "bad", {"README.md": "[x](nope.md)\n"})
    assert runner.invoke(app, ["audit", str(clean)]).exit_code == 0
    assert runner.invoke(app, ["audit", str(bad)]).exit_code == 1
    assert runner.invoke(app, ["audit", str(tmp_path / "missing")]).exit_code == 3
    assert runner.invoke(app, ["audit", str(clean), "--only", "RT777"]).exit_code == 2
    assert runner.invoke(app, ["audit", str(clean), "--format", "pdf"]).exit_code == 2


def test_json_format_prints_only_json_to_stdout(tmp_path: Path) -> None:
    bad = write_tree(tmp_path / "bad", {"README.md": "[x](nope.md)\n"})
    result = runner.invoke(app, ["audit", str(bad), "--format", "json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["summary"]["passed"] is False


def test_html_and_output_directory(tmp_path: Path) -> None:
    repo = write_tree(tmp_path / "r", {"README.md": "# ok\n"})
    out = tmp_path / "reports"
    result = runner.invoke(
        app, ["audit", str(repo), "-f", "html", "-f", "json", "-o", str(out), "-q"]
    )
    assert result.exit_code == 0
    assert (out / "report.html").exists() and (out / "report.json").exists()


def test_terminal_report_and_strict(tmp_path: Path) -> None:
    repo = write_tree(
        tmp_path / "r", {"README.md": "[g](build/x.html)\n", ".gitignore": "build/\n"}
    )
    plain = runner.invoke(app, ["audit", str(repo)])
    assert plain.exit_code == 0 and "PASSED" in plain.stdout
    assert runner.invoke(app, ["audit", str(repo), "--strict"]).exit_code == 1
    verbose = runner.invoke(app, ["audit", str(repo), "-v"])
    assert "expected:" in verbose.stdout


def test_rules_and_config_commands(tmp_path: Path) -> None:
    assert "RT001" in runner.invoke(app, ["rules", "list"]).stdout
    assert "broken-internal-link" in runner.invoke(app, ["rules", "show", "RT001"]).stdout
    assert runner.invoke(app, ["rules", "show", "RT999"]).exit_code == 2
    assert runner.invoke(app, ["config", "init", str(tmp_path)]).exit_code == 0
    assert runner.invoke(app, ["config", "init", str(tmp_path)]).exit_code == 2
    assert runner.invoke(app, ["config", "validate", str(tmp_path)]).exit_code == 0
    (tmp_path / "repotruth.toml").write_text("[audit]\nbogus = 1\n")
    assert runner.invoke(app, ["config", "validate", str(tmp_path)]).exit_code == 2


def test_verify_commands_is_dry_run_by_default(tmp_path: Path) -> None:
    repo = write_tree(tmp_path / "r", {"README.md": "```bash\npython --version\n```\n"})
    dry = runner.invoke(app, ["verify-commands", str(repo), "-f", "json"])
    assert dry.exit_code == 0 and "Dry run" in dry.stdout
    ran = runner.invoke(app, ["verify-commands", str(repo), "--execute", "-f", "json"])
    assert ran.exit_code == 0 and "VERIFIED" in ran.stdout
