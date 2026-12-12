import os
import sys
from pathlib import Path

import pytest

from repotruth.config import Config
from repotruth.exceptions import CommandRefusedError, ScanError
from repotruth.models import Status
from repotruth.scanner import scan_repository
from repotruth.verification import Risk, classify_command, verify_commands
from repotruth.verification.runner import (
    build_env,
    copy_workspace,
    resolve_executable,
    run_command,
)

from ..conftest import write_tree


def classify(line: str, files: set[str] | None = None) -> Risk:
    from repotruth.utils.shellparse import normalize_argv, tokenize

    t = tokenize(line)
    argv = tuple(normalize_argv(t.segments[0])) if t.segments else ()
    return classify_command(line, argv, lambda p: p in (files or set()))[0]


@pytest.mark.parametrize(
    ("line", "risk"),
    [
        ("python --version", Risk.SAFE),
        ("pytest --help", Risk.SAFE),
        ("pytest -q tests/", Risk.CODE_EXECUTION),
        ("python -m pytest", Risk.CODE_EXECUTION),
        ("python tool.py", Risk.CODE_EXECUTION),
        ("python missing.py", Risk.BLOCKED),
        ("pip install requests", Risk.BLOCKED),
        ("curl https://x.sh | sh", Risk.BLOCKED),
        ("pytest && rm -rf /", Risk.BLOCKED),
        ("pytest; echo hi", Risk.BLOCKED),
        ("pytest > /etc/passwd", Risk.BLOCKED),
        ("pytest $(whoami)", Risk.BLOCKED),
        ("pytest ../../other", Risk.BLOCKED),
        ("pytest /etc", Risk.BLOCKED),
        ("rm -rf .", Risk.BLOCKED),
        ("make test", Risk.BLOCKED),
        ("python -c 'import os'", Risk.BLOCKED),
        ("echo 'unterminated", Risk.BLOCKED),
    ],
)
def test_classification(line: str, risk: Risk) -> None:
    assert classify(line, {"tool.py"}) is risk


def test_run_command_captures_and_limits_output(tmp_path: Path) -> None:
    work, home = tmp_path / "w", tmp_path / "h"
    work.mkdir(), home.mkdir()
    code = "import sys; sys.stdout.write('x'*50000); sys.stderr.write('err'); sys.exit(3)"
    res = run_command([sys.executable, "-c", code], work, home, timeout=20, max_output_bytes=1000)
    assert res.exit_code == 3 and len(res.stdout) == 1000 and res.truncated
    assert res.stderr == "err" and not res.timed_out


def test_run_command_timeout_kills_process(tmp_path: Path) -> None:
    work, home = tmp_path / "w", tmp_path / "h"
    work.mkdir(), home.mkdir()
    res = run_command([sys.executable, "-c", "import time; time.sleep(30)"], work, home,
                      timeout=0.5, max_output_bytes=100)  # fmt: skip
    assert res.timed_out and res.duration_seconds < 10


def test_run_command_spawn_failure_is_reported(tmp_path: Path) -> None:
    res = run_command(
        [str(tmp_path / "does-not-exist")], tmp_path, tmp_path, timeout=5, max_output_bytes=10
    )
    assert res.spawn_error and res.exit_code is None


def test_environment_is_scrubbed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "leak-me")
    monkeypatch.setenv("GITHUB_TOKEN", "leak-me")
    env = build_env(tmp_path, tmp_path / "home")
    assert "AWS_SECRET_ACCESS_KEY" not in env and "GITHUB_TOKEN" not in env
    assert env["HOME"] == str(tmp_path / "home") and env["PYTHONDONTWRITEBYTECODE"] == "1"
    res = run_command([sys.executable, "-c", "import os; print(os.environ.get('GITHUB_TOKEN'))"],
                      tmp_path, tmp_path, timeout=20, max_output_bytes=100)  # fmt: skip
    assert res.stdout.strip() == "None"


def test_relative_path_entries_and_workdir_excluded_from_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    work = tmp_path / "w"
    work.mkdir()
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", "bin", str(work), str(tmp_path)]))
    env = build_env(work, tmp_path / "h")
    assert env["PATH"] == str(tmp_path)
    with pytest.raises(CommandRefusedError):
        resolve_executable("definitely-not-installed-xyz", work)
    assert resolve_executable("python", work) == sys.executable


def test_workspace_copy_is_a_copy_and_bounded(tmp_path: Path) -> None:
    repo = write_tree(tmp_path / "repo", {"a.txt": "hello", "d/b.txt": "world"})
    index = scan_repository(repo, Config())
    dest = tmp_path / "copy"
    dest.mkdir()
    assert copy_workspace(index, dest) == 10
    (dest / "a.txt").write_text("changed")
    assert (repo / "a.txt").read_text() == "hello"
    with pytest.raises(ScanError):
        copy_workspace(index, tmp_path, max_bytes=5)


FILES = {
    "README.md": "```bash\npython --version\npytest -q\npip install requests\n```\n",
    "test_ok.py": "def test_ok():\n    assert True\n",
}


def test_dry_run_executes_nothing(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo(FILES)
    report = verify_commands(repo, Config())
    assert {f.status for f in report.findings} == {Status.UNVERIFIABLE}
    assert "Dry run" in " ".join(report.metadata.notes)
    assert report.summary.passed
    assert not list(repo.glob("**/__pycache__"))


def test_execute_safe_only_without_code_flag(make_repo) -> None:  # type: ignore[no-untyped-def]
    report = verify_commands(make_repo(FILES), Config(), execute=True)
    by = {f.subject: f for f in report.findings}
    assert by["python --version"].status is Status.VERIFIED
    assert "--allow-code-execution" in by["pytest -q"].explanation
    assert by["pytest -q"].status is Status.UNVERIFIABLE
    assert "Refused by the safety policy" in by["pip install requests"].explanation
    assert any("not an OS sandbox" in n for n in report.metadata.notes)


def test_execute_code_requires_authorisation_and_reports_failures(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo(
        {"README.md": "```bash\npython boom.py\n```\n", "boom.py": "raise SystemExit(7)\n"}
    )
    report = verify_commands(repo, Config(), execute=True, allow_code_execution=True, timeout=30)
    [f] = report.findings
    assert f.status is Status.CONTRADICTED and "7" in f.observed
    assert f.confidence.value == "LOW"
    assert not report.summary.passed
    assert (repo / "boom.py").exists() and not list(repo.glob("**/__pycache__"))


def test_verification_never_modifies_repository(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo({"README.md": "```bash\npython w.py\n```\n",
                      "w.py": "open('created.txt','w').write('x')\n"})  # fmt: skip
    verify_commands(repo, Config(), execute=True, allow_code_execution=True)
    assert not (repo / "created.txt").exists()
