"""Static, execution-free inspection of ``setup.py``.

The file is parsed with :mod:`ast`; only literal keyword arguments of the
``setup(...)`` call are evaluated (with :func:`ast.literal_eval`). Anything
dynamic is recorded as unresolved rather than guessed.
"""

import ast
from dataclasses import dataclass, field
from typing import Any

from repotruth.exceptions import ParseError
from repotruth.parsers.types import (
    EntryPoint,
    ManifestBase,
    PythonRequirement,
    make_declared,
)

_KEYS = ("name", "python_requires", "install_requires", "extras_require", "entry_points")


@dataclass
class SetupPy(ManifestBase):
    found_setup_call: bool = False
    unresolved: list[str] = field(default_factory=list)


def _find_setup_call(tree: ast.AST) -> ast.Call | None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (isinstance(func, ast.Name) and func.id == "setup") or (
            isinstance(func, ast.Attribute) and func.attr == "setup"
        ):
            return node
    return None


def parse_setup_py(text: str, path: str) -> SetupPy:
    """Inspect ``text`` without executing it. Raises :class:`ParseError` on syntax errors."""
    try:
        tree = ast.parse(text, filename=path)
    except SyntaxError as exc:
        raise ParseError(f"invalid Python syntax: {exc.msg}", exc.lineno) from exc
    except (RecursionError, MemoryError, ValueError) as exc:
        raise ParseError("setup.py could not be parsed safely") from exc

    result = SetupPy(path=path)
    call = _find_setup_call(tree)
    if call is None:
        return result
    result.found_setup_call = True
    if any(kw.arg is None for kw in call.keywords):
        result.unresolved.append("**kwargs")
        result.extras_unknown = True

    values: dict[str, tuple[Any, int]] = {}
    for kw in call.keywords:
        if kw.arg not in _KEYS:
            continue
        try:
            values[kw.arg] = (ast.literal_eval(kw.value), kw.value.lineno)
        except (ValueError, TypeError, SyntaxError, MemoryError, RecursionError):
            result.unresolved.append(kw.arg)
            if kw.arg == "extras_require":
                result.extras_unknown = True

    name = values.get("name", (None, 0))[0]
    result.name = name if isinstance(name, str) else None
    if "python_requires" in values and isinstance(values["python_requires"][0], str):
        val, line = values["python_requires"]
        result.python_requires = PythonRequirement(val, path, "python_requires", line)
    if "install_requires" in values:
        val, line = values["install_requires"]
        if isinstance(val, list | tuple):
            for item in val:
                if isinstance(item, str):
                    result.dependencies.append(make_declared(item, path, "main", line))
    if "extras_require" in values:
        val, line = values["extras_require"]
        if isinstance(val, dict):
            for extra, reqs in val.items():
                result.extras.add(str(extra))
                for item in reqs if isinstance(reqs, list | tuple) else []:
                    if isinstance(item, str):
                        result.dependencies.append(
                            make_declared(item, path, f"optional:{extra}", line)
                        )
    if "entry_points" in values:
        val, line = values["entry_points"]
        scripts = val.get("console_scripts", []) if isinstance(val, dict) else []
        for item in scripts if isinstance(scripts, list | tuple) else []:
            if isinstance(item, str) and "=" in item:
                ep_name, _, target = item.partition("=")
                result.entry_points.append(EntryPoint(ep_name.strip(), target.strip(), path, line))
    return result
