import pytest

from repotruth.exceptions import ParseError
from repotruth.parsers import parse_pyproject, parse_setup_cfg, parse_setup_py

PYPROJECT = """\
[build-system]
requires = ["setuptools>=61"]

[project]
name = "demo"
version = "1.0"
requires-python = ">=3.10"
readme = "README.md"
dependencies = ["requests>=2", "bad req!!"]

[project.optional-dependencies]
dev = ["pytest"]

[project.scripts]
demo = "demo.cli:main"

[dependency-groups]
lint = ["ruff"]

[tool.uv.sources]
local = { path = "../local" }
"""


def test_pyproject_fields() -> None:
    pp = parse_pyproject(PYPROJECT, "pyproject.toml")
    assert pp.name == "demo"
    assert pp.python_requires and pp.python_requires.specifier == ">=3.10"
    assert pp.python_requires.line == 7
    assert pp.extras == {"dev"}
    assert [e.name for e in pp.entry_points] == ["demo"]
    assert pp.entry_points[0].line == 15  # the `demo = ...` line, not `name = "demo"`
    assert pp.readme == "README.md"
    assert ("local", "../local") in pp.uv_path_sources
    groups = {d.group for d in pp.dependencies}
    assert groups == {"main", "optional:dev", "group:lint", "build"}
    bad = [d for d in pp.dependencies if d.error]
    assert [d.raw for d in bad] == ["bad req!!"]


def test_pyproject_invalid_toml() -> None:
    with pytest.raises(ParseError) as err:
        parse_pyproject("[project\nname=1", "pyproject.toml")
    assert err.value.line is not None


def test_pyproject_structure_problem() -> None:
    pp = parse_pyproject('[project]\nname="x"\ndependencies = "nope"\n', "pyproject.toml")
    assert pp.problems


def test_setup_cfg() -> None:
    text = """\
[metadata]
name = demo
long_description = file: README.md
classifiers =
    Programming Language :: Python :: 3.9

[options]
python_requires = >=3.9
install_requires =
    requests>=2
    # comment
    click

[options.extras_require]
dev = pytest

[options.entry_points]
console_scripts =
    demo = demo.cli:main
"""
    cfg = parse_setup_cfg(text, "setup.cfg")
    assert cfg.name == "demo"
    assert cfg.long_description_file == "README.md"
    assert cfg.python_requires and cfg.python_requires.specifier == ">=3.9"
    assert [d.raw for d in cfg.dependencies if d.group == "main"] == ["requests>=2", "click"]
    assert cfg.extras == {"dev"}
    assert cfg.entry_points[0].target == "demo.cli:main"


def test_setup_cfg_invalid() -> None:
    with pytest.raises(ParseError):
        parse_setup_cfg("no section header\n", "setup.cfg")


def test_setup_py_static_only() -> None:
    text = """\
import os
from setuptools import setup
setup(
    name="demo",
    python_requires=">=3.8",
    install_requires=["requests"],
    extras_require={"dev": ["pytest"]},
    entry_points={"console_scripts": ["demo=demo:main"]},
    version=os.environ["V"],
)
"""
    sp = parse_setup_py(text, "setup.py")
    assert sp.found_setup_call and sp.name == "demo"
    assert sp.extras == {"dev"}
    assert sp.entry_points[0].name == "demo"
    assert sp.unresolved == []


def test_setup_py_dynamic_values_are_unresolved_not_executed(
    tmp_path: pytest.TempPathFactory,
) -> None:
    text = "from setuptools import setup\nsetup(name='x', extras_require=build_extras())\n"
    sp = parse_setup_py(text, "setup.py")
    assert "extras_require" in sp.unresolved and sp.extras_unknown


def test_setup_py_syntax_error() -> None:
    with pytest.raises(ParseError) as err:
        parse_setup_py("def (:\n", "setup.py")
    assert err.value.line == 1
