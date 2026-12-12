"""Parser for ``setup.cfg`` (setuptools declarative configuration)."""

import configparser
from dataclasses import dataclass, field

from repotruth.exceptions import ParseError
from repotruth.parsers.configfiles import ini_error_line
from repotruth.parsers.types import (
    EntryPoint,
    ManifestBase,
    PythonRequirement,
    find_line,
    make_declared,
)


@dataclass
class SetupCfg(ManifestBase):
    long_description_file: str | None = None
    package_dirs: list[str] = field(default_factory=list)


def _multiline(value: str) -> list[str]:
    items: list[str] = []
    for raw in value.splitlines():
        item = raw.split("#", 1)[0].strip() if raw.strip().startswith("#") else raw.strip()
        if item and not item.startswith("#"):
            items.append(item)
    return items


def parse_setup_cfg(text: str, path: str) -> SetupCfg:
    """Parse ``text``. Raises :class:`ParseError` for invalid INI syntax."""
    parser = configparser.ConfigParser(interpolation=None, strict=False)
    try:
        parser.read_string(text)
    except configparser.Error as exc:
        raise ParseError(f"invalid setup.cfg: {type(exc).__name__}", ini_error_line(exc)) from exc

    cfg = SetupCfg(path=path)
    metadata = parser["metadata"] if parser.has_section("metadata") else {}
    options = parser["options"] if parser.has_section("options") else {}

    cfg.name = metadata.get("name")
    long_desc = metadata.get("long_description", "")
    if long_desc.strip().startswith("file:"):
        cfg.long_description_file = long_desc.strip()[len("file:") :].split(",")[0].strip()
    cfg.classifiers = _multiline(metadata.get("classifiers", ""))

    py_req = options.get("python_requires")
    if py_req:
        cfg.python_requires = PythonRequirement(
            py_req.strip(), path, "python_requires", find_line(text, "python_requires")
        )
    for raw in _multiline(options.get("install_requires", "")):
        cfg.dependencies.append(make_declared(raw, path, "main", find_line(text, raw)))
    if parser.has_section("options.extras_require"):
        for extra, value in parser["options.extras_require"].items():
            cfg.extras.add(extra)
            for raw in _multiline(value):
                cfg.dependencies.append(
                    make_declared(raw, path, f"optional:{extra}", find_line(text, raw))
                )
    if parser.has_section("options.entry_points"):
        scripts = parser["options.entry_points"].get("console_scripts", "")
        for item in _multiline(scripts):
            name, _, target = item.partition("=")
            if target.strip():
                cfg.entry_points.append(
                    EntryPoint(name.strip(), target.strip(), path, find_line(text, item))
                )
    if parser.has_section("options.packages.find"):
        where = parser["options.packages.find"].get("where", "")
        cfg.package_dirs.extend(_multiline(where))
    return cfg
