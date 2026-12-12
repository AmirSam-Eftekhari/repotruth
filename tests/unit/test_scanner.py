import os
from pathlib import Path

import pytest

from repotruth.config import Config, parse_config_text
from repotruth.exceptions import PathSecurityError, ScanError
from repotruth.scanner import PathState, SafeReader, resolve_root, scan_repository

from ..conftest import write_tree


def scan(root: Path, toml: str = "") -> object:
    return scan_repository(root, parse_config_text(toml) if toml else Config())


def test_index_is_sorted_and_excludes_defaults(tmp_path: Path) -> None:
    write_tree(
        tmp_path,
        {
            "b.py": "",
            "a/x.md": "",
            "node_modules/p/i.js": "",
            ".git/HEAD": "",
            "__pycache__/c.pyc": "",
        },
    )
    index = scan(tmp_path)
    assert list(index.files) == ["a/x.md", "b.py"]
    assert index.lookup("node_modules/p/i.js").state is PathState.EXCLUDED
    assert index.has_git_dir
    assert index.lookup(".git/HEAD").state in (PathState.MISSING, PathState.EXCLUDED)


def test_gitignore_hierarchy_and_negation(tmp_path: Path) -> None:
    write_tree(
        tmp_path,
        {
            ".gitignore": "*.log\nbuild/\n!keep.log\n",
            "a.log": "",
            "keep.log": "",
            "build/out.txt": "",
            "src/.gitignore": "secret.txt\n",
            "src/secret.txt": "",
            "src/ok.txt": "",
            "src/x.log": "",
        },
    )
    index = scan(tmp_path)
    assert set(index.files) == {".gitignore", "keep.log", "src/.gitignore", "src/ok.txt"}
    assert index.lookup("build/out.txt").state is PathState.IGNORED
    assert index.lookup("src/secret.txt").state is PathState.IGNORED
    assert index.lookup("never/created.log").state is PathState.IGNORED
    assert index.lookup("never/created.txt").state is PathState.MISSING


def test_respect_gitignore_off(tmp_path: Path) -> None:
    write_tree(tmp_path, {".gitignore": "*.log\n", "a.log": ""})
    index = scan(tmp_path, "[scanner]\nrespect_gitignore = false\n")
    assert "a.log" in index.files


def test_case_variant_hint_and_unicode_normalisation(tmp_path: Path) -> None:
    write_tree(tmp_path, {"Docs/Guide.md": "", "café.md": ""})
    index = scan(tmp_path)
    look = index.lookup("docs/guide.md")
    assert look.state is PathState.MISSING and look.case_variant == "Docs/Guide.md"
    assert index.lookup("cafe\u0301.md").state is PathState.FILE  # NFD input matches NFC file


def test_max_files_aborts(tmp_path: Path) -> None:
    write_tree(tmp_path, {f"f{i}.txt": "" for i in range(5)})
    with pytest.raises(ScanError, match="more than 3 files"):
        scan(tmp_path, "[audit]\nmax_files = 3\n")


def test_resolve_root(tmp_path: Path) -> None:
    (tmp_path / ".git").mkdir()
    sub = tmp_path / "a" / "b"
    sub.mkdir(parents=True)
    assert resolve_root(sub) == sub.resolve()
    assert resolve_root(sub, discover=True) == tmp_path.resolve()
    with pytest.raises(ScanError):
        resolve_root(tmp_path / "missing")
    (tmp_path / "f.txt").write_text("x")
    with pytest.raises(ScanError):
        resolve_root(tmp_path / "f.txt")


def test_reader_refuses_unindexed_paths_and_respects_size(tmp_path: Path) -> None:
    write_tree(tmp_path, {"ok.md": "hello", "big.md": "x" * 100})
    index = scan(tmp_path)
    reader = SafeReader(index, max_bytes=50)
    assert reader.read_text("ok.md") == "hello"
    with pytest.raises(PathSecurityError):
        reader.read_text("../outside.md")
    with pytest.raises(Exception, match="exceeds"):
        reader.read_text("big.md")
    assert reader.failures["big.md"].kind == "too_large"


def test_binary_file_is_unreadable(tmp_path: Path) -> None:
    write_tree(tmp_path, {"b.md": b"abc\x00def"})
    reader = SafeReader(scan(tmp_path), max_bytes=1000)
    with pytest.raises(Exception, match="binary"):
        reader.read_text("b.md")


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="symlinks unavailable")
def test_symlinks_not_followed_by_default(tmp_path: Path) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.md").write_text("secret")
    root = tmp_path / "repo"
    root.mkdir()
    (root / "real.md").write_text("x")
    try:
        (root / "link.md").symlink_to(outside / "secret.md")
        (root / "dirlink").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("cannot create symlinks on this platform")
    index = scan_repository(root, Config())
    assert list(index.files) == ["real.md"]
    assert {"link.md", "dirlink"} <= index.symlinks
    assert any("symlink" in s.reason for s in index.skipped)
    followed = scan_repository(root, parse_config_text("[scanner]\nfollow_symlinks = true\n"))
    assert "link.md" not in followed.files  # target outside root is refused even when following
    assert "dirlink" not in followed.dirs
