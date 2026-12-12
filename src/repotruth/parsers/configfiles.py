"""Generic TOML / YAML / JSON / INI parsing with defensive limits.

Error messages are built from structured fields only (never from the
offending source text) so a malformed file cannot leak secrets into reports.
"""

import configparser
import json
import re
import tomllib
from typing import Any

import yaml

from repotruth.exceptions import ParseError

_YAML_MAX_ALIASES = 50
_TOML_LINE = re.compile(r"\(at line (\d+)")


def toml_error_line(exc: tomllib.TOMLDecodeError) -> int | None:
    match = _TOML_LINE.search(str(exc))
    return int(match.group(1)) if match else None


def ini_error_line(exc: configparser.Error) -> int | None:
    """Best-effort line number from a configparser error (attributes vary by Python version)."""
    lineno = getattr(exc, "lineno", None)
    if isinstance(lineno, int):
        return lineno
    errors = getattr(exc, "errors", None)
    if errors:
        first = errors[0][0]
        if isinstance(first, int):
            return first
    return None


def detect_format(path: str) -> str | None:
    """Map a file name to ``toml`` / ``yaml`` / ``json`` / ``ini`` or ``None``."""
    name = path.rsplit("/", 1)[-1].lower()
    if name.endswith(".toml"):
        return "toml"
    if name.endswith((".yaml", ".yml")):
        return "yaml"
    if name.endswith(".json"):
        return "json"
    if name.endswith(".ini") or name in {"setup.cfg", ".coveragerc", ".flake8", "tox.ini"}:
        return "ini"
    return None


def _parse_yaml(text: str) -> Any:
    try:
        aliases = sum(
            1 for ev in yaml.parse(text, Loader=yaml.SafeLoader) if isinstance(ev, yaml.AliasEvent)
        )
        if aliases > _YAML_MAX_ALIASES:
            raise ParseError(f"YAML uses {aliases} aliases (limit {_YAML_MAX_ALIASES})")
        return yaml.safe_load(text)
    except yaml.MarkedYAMLError as exc:
        mark = exc.problem_mark
        what = exc.problem or "syntax error"
        raise ParseError(f"invalid YAML: {what}", mark.line + 1 if mark else None) from exc
    except yaml.YAMLError as exc:
        raise ParseError("invalid YAML") from exc
    except RecursionError as exc:
        raise ParseError("YAML nesting is too deep") from exc


def _parse_ini(text: str) -> dict[str, dict[str, str]]:
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    parser.optionxform = str  # type: ignore[assignment,method-assign]  # keep key case
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        raise ParseError(f"invalid INI: {type(exc).__name__}", ini_error_line(exc)) from exc
    return {section: dict(parser[section]) for section in parser.sections()}


def parse_config(text: str, fmt: str) -> Any:
    """Parse ``text`` as ``fmt``; raises :class:`ParseError` on invalid input."""
    try:
        if fmt == "toml":
            return tomllib.loads(text)
        if fmt == "json":
            return json.loads(text)
        if fmt == "yaml":
            return _parse_yaml(text)
        if fmt == "ini":
            return _parse_ini(text)
    except tomllib.TOMLDecodeError as exc:
        raise ParseError(f"invalid TOML: {exc}", toml_error_line(exc)) from exc
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON: {exc.msg}", exc.lineno) from exc
    except RecursionError as exc:
        raise ParseError(f"{fmt.upper()} nesting is too deep") from exc
    raise ParseError(f"unsupported configuration format: {fmt}")


def flatten_keys(data: Any, prefix: str = "") -> set[str]:
    """Dotted key paths of a parsed document (tables and leaves; list items ignored)."""
    keys: set[str] = set()
    if isinstance(data, dict):
        for key, value in data.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            keys.add(path)
            keys |= flatten_keys(value, path)
    return keys
