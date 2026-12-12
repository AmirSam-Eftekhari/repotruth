import json
from pathlib import Path

from repotruth.audit import run_audit
from repotruth.config import Config
from repotruth.models import AuditReport, Status
from repotruth.reporters import render_html, render_json
from repotruth.service import AuditOptions, Streams, run_audit_command

from ..conftest import write_tree

GOOD = {
    "README.md": (
        "# Good\n\nRequires Python 3.11+. See the [guide](docs/guide.md#usage).\n\n"
        "```bash\npip install -e .[dev]\npytest tests/\ngood --help\n```\n\n"
        "Config lives in `pyproject.toml`; code in `src/good/`.\n"
    ),
    "docs/guide.md": "# Guide\n## Usage\nBack to [README](../README.md).\n",
    "pyproject.toml": (
        '[project]\nname = "good"\nversion = "1.0"\nrequires-python = ">=3.11"\n'
        'readme = "README.md"\ndependencies = ["requests>=2"]\n'
        '[project.optional-dependencies]\ndev = ["pytest"]\n[project.scripts]\ngood = "good.cli:main"\n'
    ),
    "src/good/__init__.py": "", "src/good/cli.py": "def main(): ...\n",
    "tests/test_good.py": "def test_x(): ...\n", ".git/HEAD": "ref: refs/heads/main\n",
}  # fmt: skip

BAD = {
    "README.md": (
        "# Bad\nPython 3.7+ only.\n[gone](docs/gone.md)\n```bash\npip install -r requirements.txt\n"
        "pip install .[nope]\nbad run\n```\nSee `src/missing.py`.\n"
    ),
    "pyproject.toml": (
        '[project]\nname = "bad"\nrequires-python = ">=3.11"\ndependencies = ["not valid!!"]\n'
        '[project.scripts]\nother = "bad.cli:main"\n'
    ),
}


def test_good_repository_passes_with_verified_evidence(tmp_path: Path) -> None:
    repo = write_tree(tmp_path / "good", GOOD)
    report = run_audit(repo, Config())
    bad = [(f.rule_id, f.title) for f in report.findings if f.status not in (Status.VERIFIED,)]
    assert report.summary.passed, bad
    verified = {f.rule_id for f in report.findings if f.status is Status.VERIFIED}
    assert {"RT003", "RT004", "RT011"} <= verified
    assert report.metadata.git and report.metadata.git.branch == "main"
    assert report.metadata.stats.claims_checked["links"] >= 2


def test_bad_repository_reports_each_expected_rule(tmp_path: Path) -> None:
    repo = write_tree(tmp_path / "bad", BAD)
    report = run_audit(repo, Config())
    by_rule = {
        f.rule_id for f in report.findings if f.status in (Status.CONTRADICTED, Status.ERROR)
    }
    assert {"RT001", "RT003", "RT004", "RT005"} <= by_rule
    # no src/ directory exists, so this reference is deliberately only a weak WARNING
    assert any(f.rule_id == "RT002" and f.status is Status.WARNING for f in report.findings)
    assert not report.summary.passed
    for f in report.findings:
        assert any(e.kind.value == "observed" for e in f.evidence)
        if f.file and f.file.endswith(".md"):
            assert f.line


def test_cli_service_end_to_end_all_formats(tmp_path: Path) -> None:
    repo = write_tree(tmp_path / "bad", BAD)
    out = tmp_path / "reports"
    import io

    streams = Streams(io.StringIO(), io.StringIO())
    code = run_audit_command(
        AuditOptions(path=repo, formats=["json", "html"], output=out, quiet=True), streams
    )
    assert code == 1
    data = json.loads((out / "report.json").read_text(encoding="utf-8"))
    assert AuditReport.model_validate(data).summary.failing_findings > 0
    assert "<!DOCTYPE html>" in (out / "report.html").read_text(encoding="utf-8")
    assert not (repo / ".repotruth").exists()


def test_report_rendering_is_stable_for_same_findings(tmp_path: Path) -> None:
    repo = write_tree(tmp_path / "bad", BAD)
    a, b = run_audit(repo, Config()), run_audit(repo, Config())
    assert [f.model_dump() for f in a.findings] == [f.model_dump() for f in b.findings]
    assert render_html(a).count("<details") == len(a.findings)
    assert json.loads(render_json(a))["findings"] == json.loads(render_json(b))["findings"]


def test_audit_nested_directory_and_discovery(tmp_path: Path) -> None:
    write_tree(tmp_path, {".git/HEAD": "ref: refs/heads/x\n", "README.md": "[a](nope.md)\n",
                          "sub/README.md": "# sub\n"})  # fmt: skip
    plain = run_audit(tmp_path / "sub", Config())
    assert plain.summary.total_findings == 0 and plain.metadata.root.endswith("sub")
    from repotruth.config import parse_config_text

    discovered = run_audit(tmp_path / "sub", parse_config_text("[scanner]\ndiscover_root = true\n"))
    assert discovered.metadata.root == str(tmp_path.resolve())
    assert discovered.summary.total_findings > 0


def test_empty_and_malformed_layouts(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    report = run_audit(empty, Config())
    assert report.summary.passed and report.metadata.stats.files_indexed == 0
    weird = write_tree(tmp_path / "weird", {"pyproject.toml": "", "setup.cfg": "", "requirements.txt": "",
                                            "README.md": ""})  # fmt: skip
    assert run_audit(weird, Config()).summary.total_findings >= 0
