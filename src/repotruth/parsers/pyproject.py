"""Parser for ``pyproject.toml`` (PEP 621, PEP 735 and a few well-known tool tables)."""

import tomllib
from dataclasses import dataclass, field
from typing import Any

from repotruth.exceptions import ParseError
from repotruth.parsers.configfiles import toml_error_line
from repotruth.parsers.types import (
    EntryPoint,
    ManifestBase,
    ManifestProblem,
    PythonRequirement,
    find_key_line,
    find_line,
    make_declared,
)


@dataclass
class PyProject(ManifestBase):
    version: str | None = None
    has_project_table: bool = False
    has_poetry: bool = False
    readme: str | None = None
    license_files: list[str] = field(default_factory=list)
    uv_path_sources: list[tuple[str, str]] = field(default_factory=list)
    package_dirs: list[str] = field(default_factory=list)
    top_level_tables: set[str] = field(default_factory=set)


def _str_list(value: Any, where: str, problems: list[ManifestProblem]) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    problems.append(ManifestProblem(f"{where} must be an array of strings"))
    return []


def parse_pyproject(text: str, path: str) -> PyProject:
    """Parse ``text``. Raises :class:`ParseError` for invalid TOML."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ParseError(f"invalid TOML: {exc}", toml_error_line(exc)) from exc
    except RecursionError as exc:
        raise ParseError("TOML nesting is too deep") from exc

    doc = PyProject(path=path)
    doc.top_level_tables = set(data)
    project = data.get("project")
    tool = data.get("tool", {}) if isinstance(data.get("tool"), dict) else {}
    doc.has_poetry = isinstance(tool.get("poetry"), dict)

    if isinstance(project, dict):
        doc.has_project_table = True
        name = project.get("name")
        doc.name = name if isinstance(name, str) else None
        version = project.get("version")
        doc.version = version if isinstance(version, str) else None

        rp = project.get("requires-python")
        if isinstance(rp, str):
            doc.python_requires = PythonRequirement(
                rp, path, "requires-python", find_line(text, "requires-python")
            )
        elif rp is not None:
            doc.problems.append(ManifestProblem("project.requires-python must be a string"))

        for raw in _str_list(project.get("dependencies"), "project.dependencies", doc.problems):
            doc.dependencies.append(make_declared(raw, path, "main", find_line(text, raw)))

        optional = project.get("optional-dependencies", {})
        if isinstance(optional, dict):
            for extra, reqs in optional.items():
                doc.extras.add(str(extra))
                for raw in _str_list(reqs, f"project.optional-dependencies.{extra}", doc.problems):
                    doc.dependencies.append(
                        make_declared(raw, path, f"optional:{extra}", find_line(text, raw))
                    )
        elif optional:
            doc.problems.append(ManifestProblem("project.optional-dependencies must be a table"))

        scripts = project.get("scripts", {})
        if isinstance(scripts, dict):
            for script, target in scripts.items():
                if isinstance(target, str):
                    doc.entry_points.append(
                        EntryPoint(str(script), target, path, find_key_line(text, str(script)))
                    )
        readme = project.get("readme")
        if isinstance(readme, str):
            doc.readme = readme
        elif isinstance(readme, dict) and isinstance(readme.get("file"), str):
            doc.readme = readme["file"]
        lic = project.get("license")
        if isinstance(lic, dict) and isinstance(lic.get("file"), str):
            doc.license_files.append(lic["file"])
        doc.license_files.extend(
            f for f in project.get("license-files", []) if isinstance(f, str) and "*" not in f
        )
        doc.classifiers = [c for c in project.get("classifiers", []) if isinstance(c, str)]

    groups = data.get("dependency-groups", {})
    if isinstance(groups, dict):
        for group, reqs in groups.items():
            if not isinstance(reqs, list):
                doc.problems.append(ManifestProblem(f"dependency-groups.{group} must be an array"))
                continue
            for item in reqs:
                if isinstance(item, str):
                    doc.dependencies.append(
                        make_declared(item, path, f"group:{group}", find_line(text, item))
                    )

    build = data.get("build-system", {})
    if isinstance(build, dict):
        for raw in _str_list(build.get("requires"), "build-system.requires", doc.problems):
            doc.dependencies.append(make_declared(raw, path, "build", find_line(text, raw)))

    uv = tool.get("uv", {})
    sources = uv.get("sources", {}) if isinstance(uv, dict) else {}
    if isinstance(sources, dict):
        for pkg, spec in sources.items():
            if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                doc.uv_path_sources.append((str(pkg), spec["path"]))

    setuptools = tool.get("setuptools", {})
    if isinstance(setuptools, dict):
        packages = setuptools.get("packages", {})
        if isinstance(packages, dict):
            find = packages.get("find", {})
            if isinstance(find, dict):
                where = find.get("where", ["."])
                doc.package_dirs.extend(w for w in _as_list(where) if isinstance(w, str))
    return doc


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]
