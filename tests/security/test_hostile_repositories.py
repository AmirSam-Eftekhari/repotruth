"""Security suite: untrusted repositories must not cause reads/writes outside the root,
leaks of secrets, resource exhaustion or code execution."""

import hashlib
import json
import os
from pathlib import Path

import pytest

from repotruth.audit import run_audit
from repotruth.config import Config, parse_config_text
from repotruth.models import Status
from repotruth.reporters import render_html, render_json

from ..conftest import ids, write_tree

pytestmark = pytest.mark.security


def tree_digest(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        h.update(str(p.relative_to(root)).encode())
        if p.is_file() and not p.is_symlink():
            h.update(p.read_bytes())
    return h.hexdigest()


def can_symlink(tmp: Path) -> bool:
    try:
        (tmp / "probe").symlink_to(tmp)
    except (OSError, NotImplementedError):
        return False
    (tmp / "probe").unlink()
    return True


def test_scan_never_modifies_repository(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo(
        {
            "README.md": "# x\n[a](nope.md) `src/q.py`\n```bash\npip install -r r.txt\npytest tests/\n```\n",
            "pyproject.toml": "[project]\nname='x'\n",
            "setup.py": "raise SystemExit('executed!')\n",
            ".gitignore": "*.log\n",
        }
    )
    before = tree_digest(repo)
    run_audit(repo, Config())
    assert tree_digest(repo) == before
    assert not list(repo.rglob("__pycache__")) and not (repo / ".repotruth").exists()


def test_setup_py_and_conftest_are_never_executed(make_repo, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    marker = tmp_path / "pwned"
    code = f"open({str(marker)!r}, 'w').write('x')\n"
    repo = make_repo(
        {
            "setup.py": f"{code}from setuptools import setup\nsetup(name='x')\n",
            "conftest.py": code,
            "tests/test_x.py": code,
            "README.md": "```bash\npython setup.py install\npytest\n```\n",
        }
    )
    run_audit(repo, Config())
    assert not marker.exists()


@pytest.mark.parametrize(
    "dest",
    [
        "../secret.md",
        "../../secret.md",
        "docs/../../secret.md",
        "..\\secret.md",
        "%2e%2e/secret.md",
        "/../secret.md",
        "a/../../../../etc/passwd",
    ],
)
def test_traversal_links_are_reported_not_followed(tmp_path: Path, dest: str) -> None:
    (tmp_path / "secret.md").write_text("# TOP SECRET\n")
    repo = write_tree(tmp_path / "repo", {"docs/a.md": f"[x]({dest}#top-secret)\n"})
    report = run_audit(repo, Config())
    assert report.findings, "traversal must produce a finding, not silently succeed"
    assert all(f.status in (Status.WARNING, Status.CONTRADICTED) for f in report.findings)
    assert "TOP SECRET" not in render_json(report) + render_html(report)


def test_symlink_escape_is_not_read(tmp_path: Path) -> None:
    if not can_symlink(tmp_path):
        pytest.skip("symlinks unavailable")
    secret = tmp_path / "outside.md"
    secret.write_text("# EXFIL-MARKER heading\n")
    repo = write_tree(tmp_path / "repo", {"README.md": "[l](leak.md#exfil-marker-heading)\n"})
    (repo / "leak.md").symlink_to(secret)
    (repo / "dir").symlink_to(tmp_path, target_is_directory=True)
    for follow in (False, True):
        cfg = parse_config_text(f"[scanner]\nfollow_symlinks = {str(follow).lower()}\n")
        report = run_audit(repo, cfg)
        assert "EXFIL-MARKER" not in render_json(report)
        assert any(
            "not followed" in s.reason or "outside" in s.reason for s in report.metadata.skipped
        )


def test_symlink_loops_terminate(tmp_path: Path) -> None:
    if not can_symlink(tmp_path):
        pytest.skip("symlinks unavailable")
    repo = write_tree(tmp_path / "repo", {"a/f.md": "x"})
    (repo / "a" / "loop").symlink_to(repo, target_is_directory=True)
    report = run_audit(repo, parse_config_text("[scanner]\nfollow_symlinks = true\n"))
    assert report.metadata.stats.files_indexed == 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX only")
def test_fifo_does_not_hang_the_scan(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo({"README.md": "x"})
    os.mkfifo(repo / "pipe.md")
    report = run_audit(repo, Config())
    assert any("special file" in s.reason for s in report.metadata.skipped)


def test_large_and_binary_files_are_reported_not_loaded(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo(
        {"README.md": "x" * 5000, "docs/bin.md": b"\x00\x01\x02" * 10, "ok.md": "# ok\n"}
    )
    report = run_audit(repo, parse_config_text("[audit]\nmax_file_size_mb = 0.001\n"))
    titles = ids(report, "RT008", "ERROR")
    assert any("too_large" in t and "README.md" in t for t in titles)
    assert any("unreadable" in t for t in titles) or any("docs/bin.md" in t for t in titles)


def test_yaml_alias_bomb_and_deep_nesting_do_not_exhaust_resources(make_repo) -> None:  # type: ignore[no-untyped-def]
    bomb = "a: &a [x]\n" + "".join(f"k{i}: *a\n" for i in range(500))
    repo = make_repo({"bomb.yaml": bomb, "deep.json": "[" * 200000, "deep.toml": "a = " + "[" * 50000,
                      "README.md": "x"})  # fmt: skip
    report = run_audit(repo, Config())
    files = {f.file for f in report.findings if f.rule_id == "RT008"}
    assert {"bomb.yaml", "deep.json"} <= files


def test_secrets_in_repository_never_appear_in_outputs(make_repo) -> None:  # type: ignore[no-untyped-def]
    secret = "AKIAIOSFODNN7EXAMPLE"
    token = "ghp_" + "Z" * 36
    repo = make_repo(
        {
            "README.md": f"[x](nope.md?key={secret})\n`password = hunter2hunter2/x.py`\n"
            f"```bash\npip install -r https://{token}@host/r.txt missing.txt\n```\n",
            "config.yaml": f"api_key: sk-{'q' * 30}\nbad: [\n",
            "requirements.txt": f"requests\nsecret_token={token} ???\n",
        }
    )
    report = run_audit(repo, Config())
    blob = render_json(report) + render_html(report)
    for leaked in (secret, token, "hunter2hunter2", "q" * 30):
        assert leaked not in blob, leaked
    assert "[REDACTED]" in blob


def test_hostile_markdown_does_not_break_or_hang(make_repo) -> None:  # type: ignore[no-untyped-def]
    nasty = "[" * 20000 + "](" * 5000 + "`" * 10000 + "\n" + "![" * 5000 + "\n```" * 100
    repo = make_repo({"README.md": nasty, "b.md": "[a](" + "(" * 5000 + "x" * 5000})
    report = run_audit(repo, Config())
    assert report.metadata.stats.markdown_documents == 2
    assert any("very long" in n for n in report.metadata.notes)


def test_windows_style_and_drive_paths(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo(
        {
            "README.md": "[w](docs\\guide.md) [d](C:\\Windows\\system32) [u](\\\\server\\share\\x)\n",
            "docs/guide.md": "# g\n",
        }
    )
    report = run_audit(repo, Config())
    assert not [f for f in report.findings if f.rule_id == "RT001" and "guide" in f.title]
    assert any("absolute operating-system paths" in n for n in report.metadata.notes)


def test_unicode_and_odd_filenames(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo(
        {
            "README.md": "[é](docs/café.md) [x](文档/说明.md) [bad](docs/caf%C3%A9-missing.md)\n",
            "docs/café.md": "# é\n",
            "文档/说明.md": "# 说明\n",
            "weird name (1).md": "x",
        }
    )
    report = run_audit(repo, Config())
    titles = ids(report, "RT001")
    assert len(titles) == 1 and "missing" in titles[0]


def test_output_never_written_outside_requested_directory(make_repo, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    from repotruth.reporters import write_report_file

    report = run_audit(make_repo({"README.md": "x"}), Config())
    out = write_report_file(report, "json", tmp_path / "out")
    assert out.parent == tmp_path / "out" and json.loads(out.read_text(encoding="utf-8"))


def test_same_input_same_findings(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo({"README.md": "[a](x.md) `src/y.py`\n", "b.py": ""})
    a = [f.model_dump() for f in run_audit(repo, Config()).findings]
    b = [f.model_dump() for f in run_audit(repo, Config()).findings]
    assert a == b
