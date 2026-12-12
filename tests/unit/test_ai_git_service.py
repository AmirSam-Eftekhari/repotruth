import json
from io import StringIO
from pathlib import Path

import pytest

from repotruth.config import AiConfig, parse_config_text
from repotruth.exceptions import ConfigError, ProviderError, ProviderUnavailableError
from repotruth.integrations.ai import AIProvider, annotate_report, get_provider
from repotruth.integrations.git import read_git_metadata
from repotruth.models import Finding, Status
from repotruth.service import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    AuditOptions,
    Streams,
    config_init,
    rule_show_text,
    rules_list_text,
    run_audit_command,
    run_verify_command,
)

from ..conftest import write_tree

SHA = "a" * 40


class FakeProvider(AIProvider):
    name = "fake"
    model = "fake-1"

    def explain(self, finding: Finding) -> str:
        finding.title = "MUTATED"  # attempts to tamper must not leak back
        return "plain words"


class FailingProvider(AIProvider):
    name = "bad"

    def explain(self, finding: Finding) -> str:
        raise ProviderError("boom")


def test_ai_disabled_by_default_and_unimplemented_providers_fail_loudly() -> None:
    assert get_provider(AiConfig()) is None
    with pytest.raises(ProviderUnavailableError):
        get_provider(AiConfig(enabled=True, provider="ollama"))


def test_annotation_is_labelled_and_never_changes_findings(audit) -> None:  # type: ignore[no-untyped-def]
    report = audit({"README.md": "[x](nope.md)\n"})
    out = annotate_report(report, FakeProvider())
    assert [f.title for f in out.findings] == [f.title for f in report.findings]
    note = out.findings[0].ai_notes[0]
    assert (note.label, note.provider, note.text) == ("AI-assisted", "fake", "plain words")
    assert report.findings[0].ai_notes == []
    errors: list[str] = []
    out2 = annotate_report(report, FailingProvider(), on_error=lambda f, e: errors.append(str(e)))
    assert errors == ["boom"] and out2.findings[0].ai_notes == []
    assert out2.summary == report.summary


def test_git_metadata_branch_commit_and_packed_refs(tmp_path: Path) -> None:
    assert read_git_metadata(tmp_path) is None
    write_tree(
        tmp_path, {".git/HEAD": "ref: refs/heads/main\n", ".git/refs/heads/main": SHA + "\n"}
    )
    info = read_git_metadata(tmp_path)
    assert info and (info.branch, info.commit, info.detached) == ("main", SHA, False)

    (tmp_path / ".git/refs/heads/main").unlink()
    (tmp_path / ".git/packed-refs").write_text(f"# pack\n{'b' * 40} refs/heads/main\n")
    info = read_git_metadata(tmp_path)
    assert info and info.commit == "b" * 40

    (tmp_path / ".git/HEAD").write_text(SHA + "\n")
    info = read_git_metadata(tmp_path)
    assert info and info.detached and info.commit == SHA


def test_git_worktree_requires_matching_backreference(tmp_path: Path) -> None:
    main = tmp_path / "main"
    wt_admin = main / ".git" / "worktrees" / "wt"
    wt = tmp_path / "wt"
    write_tree(wt_admin, {"HEAD": "ref: refs/heads/feature\n", "commondir": "../..",
                          "gitdir": str(wt / ".git")})  # fmt: skip
    write_tree(main / ".git", {"refs/heads/feature": SHA})
    write_tree(wt, {".git": f"gitdir: {wt_admin}\n"})
    info = read_git_metadata(wt)
    assert info and info.worktree and info.branch == "feature" and info.commit == SHA

    forged = tmp_path / "forged"
    write_tree(forged, {".git": f"gitdir: {tmp_path / 'main' / '.git'}\n"})
    assert read_git_metadata(forged) is None
    forged2 = tmp_path / "forged2"
    write_tree(forged2, {".git": "gitdir: /etc\n"})
    assert read_git_metadata(forged2) is None


def streams() -> tuple[Streams, StringIO, StringIO]:
    out, err = StringIO(), StringIO()
    return Streams(out, err), out, err


def test_exit_codes_and_json_to_stdout(make_repo) -> None:  # type: ignore[no-untyped-def]
    bad = make_repo({"README.md": "[x](nope.md)\n"})
    s, out, err = streams()
    assert run_audit_command(AuditOptions(path=bad, formats=["json"]), s) == EXIT_FINDINGS
    assert json.loads(out.getvalue())["summary"]["passed"] is False
    assert err.getvalue() == ""


def test_exit_zero_when_clean_and_strict_promotes_warnings(tmp_path: Path) -> None:
    write_tree(tmp_path, {"README.md": "[g](build/o.html)\n", ".gitignore": "build/\n"})
    s, _out, _ = streams()
    assert run_audit_command(AuditOptions(path=tmp_path, formats=["json"]), s) == EXIT_OK
    s2, _, _ = streams()
    assert (
        run_audit_command(AuditOptions(path=tmp_path, formats=["json"], strict=True), s2)
        == EXIT_FINDINGS
    )


def test_operational_errors_have_exit_code_3_and_config_errors_2(tmp_path: Path) -> None:
    s, _, err = streams()
    assert run_audit_command(AuditOptions(path=tmp_path / "missing"), s) == EXIT_ERROR
    assert "error:" in err.getvalue()
    write_tree(tmp_path, {"repotruth.toml": "[audit]\nbogus = 1\n"})
    s2, _, err2 = streams()
    assert run_audit_command(AuditOptions(path=tmp_path), s2) == 2
    assert "bogus" in err2.getvalue()
    s3, _, _ = streams()
    assert (
        run_audit_command(AuditOptions(path=tmp_path, config_path=tmp_path / "nope.toml"), s3) == 2
    )


def test_unknown_rule_is_usage_error(tmp_path: Path) -> None:
    s, _, err = streams()
    assert run_audit_command(AuditOptions(path=tmp_path, only=["RT777"]), s) == 2
    assert "RT777" in err.getvalue()


def test_file_formats_written_to_output_dir(make_repo, tmp_path: Path) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo({"README.md": "# ok\n"})
    out_dir = tmp_path / "reports"
    s, out, _err = streams()
    code = run_audit_command(
        AuditOptions(path=repo, formats=["json", "html"], output=out_dir, quiet=True), s
    )
    assert code == EXIT_OK and out.getvalue() == ""
    assert (out_dir / "report.json").is_file() and (out_dir / "report.html").is_file()
    assert not (repo / ".repotruth").exists()


def test_verify_command_exit_codes(make_repo) -> None:  # type: ignore[no-untyped-def]
    repo = make_repo(
        {"README.md": "```bash\npython boom.py\n```\n", "boom.py": "raise SystemExit(2)\n"}
    )
    kwargs = {
        "timeout": 20,
        "formats": ["json"],
        "output": None,
        "config_path": None,
        "quiet": False,
        "verbose": False,
    }
    s, _out, _ = streams()
    assert (
        run_verify_command(repo, execute=False, allow_code_execution=False, streams=s, **kwargs)
        == EXIT_OK
    )
    s2, _out2, _ = streams()
    assert (
        run_verify_command(repo, execute=True, allow_code_execution=True, streams=s2, **kwargs)
        == EXIT_FINDINGS
    )
    s3, _, _err3 = streams()
    assert (
        run_verify_command(
            repo, execute=False, allow_code_execution=False, streams=s3, **{**kwargs, "timeout": 0}
        )
        == 2
    )


def test_rules_text_and_config_init(tmp_path: Path) -> None:
    listing = rules_list_text()
    assert all(f"RT{n:03d}" in listing for n in range(1, 16)) and "RTV001" in listing
    assert "RT001" in (rule_show_text("rt001") or "") and rule_show_text("RTV001")
    assert rule_show_text("RT999") is None
    target = config_init(tmp_path, force=False)
    assert parse_config_text(target.read_text(encoding="utf-8"))
    with pytest.raises(ConfigError):
        config_init(tmp_path, force=False)
    assert config_init(tmp_path, force=True) == target
    with pytest.raises(ConfigError):
        config_init(tmp_path / "missing", force=False)


def test_status_enum_values_are_the_documented_set() -> None:
    assert {s.value for s in Status} == {
        "VERIFIED", "CONTRADICTED", "UNVERIFIABLE", "WARNING", "ERROR", "NOT_APPLICABLE",
    }  # fmt: skip
    assert parse_config_text("") is not None
