"""Shared fixtures: temporary repositories and a network guard."""

import itertools
import socket
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

from repotruth.audit import run_audit
from repotruth.config import Config, parse_config_text
from repotruth.models.report import AuditReport


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test (or code path) that tries to open a network connection."""

    def blocked(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("network access attempted during a test")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)


def write_tree(root: Path, files: Mapping[str, str | bytes]) -> Path:
    """Create ``files`` (relative POSIX path -> content) under ``root``."""
    for rel, content in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8", newline="\n")
    return root


@pytest.fixture
def make_repo(tmp_path: Path) -> Callable[[Mapping[str, str | bytes]], Path]:
    counter = itertools.count()

    def build(files: Mapping[str, str | bytes]) -> Path:
        n = next(counter)
        root = tmp_path / ("repo" if n == 0 else f"repo{n}")
        root.mkdir()
        return write_tree(root, files)

    return build


@pytest.fixture
def audit(make_repo: Callable[[Mapping[str, str | bytes]], Path]) -> Callable[..., AuditReport]:
    """Build a repo from ``files`` and audit it. Extra kwargs go to ``run_audit``."""

    def run(
        files: Mapping[str, str | bytes], config_toml: str = "", **kwargs: object
    ) -> AuditReport:
        root = make_repo(files)
        config: Config = parse_config_text(config_toml) if config_toml else Config()
        return run_audit(root, config, **kwargs)  # type: ignore[arg-type]

    return run


def ids(report: AuditReport, rule: str, status: str | None = None) -> list[str]:
    """Titles of findings for ``rule`` (optionally filtered by status)."""
    return [
        f.title
        for f in report.findings
        if f.rule_id == rule and (status is None or f.status.value == status)
    ]
