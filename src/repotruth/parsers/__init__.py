"""Parsers for documentation and project manifests. None of them execute code."""

from repotruth.parsers.configfiles import detect_format, flatten_keys, parse_config
from repotruth.parsers.markdown import ParsedMarkdown, parse_markdown
from repotruth.parsers.pyproject import PyProject, parse_pyproject
from repotruth.parsers.requirements import ParsedRequirements, parse_requirements
from repotruth.parsers.setupcfg import SetupCfg, parse_setup_cfg
from repotruth.parsers.setuppy import SetupPy, parse_setup_py

__all__ = [
    "ParsedMarkdown",
    "ParsedRequirements",
    "PyProject",
    "SetupCfg",
    "SetupPy",
    "detect_format",
    "flatten_keys",
    "parse_config",
    "parse_markdown",
    "parse_pyproject",
    "parse_requirements",
    "parse_setup_cfg",
    "parse_setup_py",
]
