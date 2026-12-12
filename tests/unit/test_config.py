from pathlib import Path

import pytest

from repotruth.config import (
    DEFAULT_CONFIG_TOML,
    Config,
    load_config,
    parse_config_text,
)
from repotruth.exceptions import ConfigError


def test_defaults_need_no_file(tmp_path: Path) -> None:
    loaded = load_config(tmp_path)
    assert loaded.source is None and loaded.config == Config()
    assert loaded.config.audit.max_file_bytes == 10 * 1024 * 1024


def test_default_template_is_valid_and_equals_defaults() -> None:
    assert parse_config_text(DEFAULT_CONFIG_TOML) == Config()


def test_spec_example_validates() -> None:
    text = """
[project]
name = "RepoTruth"
[audit]
strict = false
max_file_size_mb = 10
[scanner]
follow_symlinks = false
respect_gitignore = true
[report]
formats = ["terminal", "json", "html"]
output_dir = ".repotruth"
[rules]
broken_internal_links = true
missing_referenced_files = true
dependency_consistency = true
configuration_consistency = true
[ai]
enabled = false
provider = "none"
"""
    assert parse_config_text(text).report.formats == ["terminal", "json", "html"]


@pytest.mark.parametrize(
    "text",
    [
        "[audit]\nmax_file_size_mb = 0\n",
        "[audit]\nunknown = 1\n",
        "[report]\nformats = []\n",
        '[report]\nformats = ["pdf"]\n',
        '[report]\nformats = ["json", "json"]\n',
        '[scanner]\nexclude = [""]\n',
        '[rules]\ndisable = ["nope"]\n',
        '[rules.RT001]\nseverity = "EXTREME"\n',
        '[ai]\nenabled = true\nprovider = "none"\n',
        '[ai]\napi_key = "sk-abc"\n',
        '[ai]\napi_key_env = "not valid!"\n',
        "[audit\n",
    ],
)
def test_invalid_config_is_rejected(text: str) -> None:
    with pytest.raises(ConfigError):
        parse_config_text(text)


def test_error_message_names_the_field() -> None:
    with pytest.raises(ConfigError, match=r"audit\.max_file_size_mb"):
        parse_config_text("[audit]\nmax_file_size_mb = -1\n")


def test_rule_enable_precedence() -> None:
    cfg = parse_config_text(
        '[rules]\ndependency_consistency = false\ndisable = ["RT001"]\n'
        "[rules.RT004]\nenabled = true\n[rules.RT001]\nenabled = true\n"
    )
    r = cfg.rules
    assert r.is_enabled("RT004", "dependency_consistency") is True  # explicit beats group
    assert r.is_enabled("RT005", "dependency_consistency") is False  # group off
    assert r.is_enabled("RT001", "broken_internal_links") is True  # per-rule beats disable


def test_repo_config_cannot_enable_ai_or_escape_output_dir(tmp_path: Path) -> None:
    (tmp_path / "repotruth.toml").write_text('[ai]\nenabled = true\nprovider = "ollama"\n')
    loaded = load_config(tmp_path)
    assert loaded.config.ai.enabled is False and not loaded.trusted
    assert any("untrusted" in n for n in loaded.notes)

    (tmp_path / "repotruth.toml").write_text('[report]\noutput_dir = "../../etc"\n')
    with pytest.raises(ConfigError, match="output_dir"):
        load_config(tmp_path)


def test_explicit_config_is_trusted(tmp_path: Path) -> None:
    cfg = tmp_path / "custom.toml"
    cfg.write_text('[ai]\nenabled = true\nprovider = "ollama"\n')
    loaded = load_config(tmp_path, cfg)
    assert loaded.trusted and loaded.config.ai.enabled
    with pytest.raises(ConfigError):
        load_config(tmp_path, tmp_path / "missing.toml")
