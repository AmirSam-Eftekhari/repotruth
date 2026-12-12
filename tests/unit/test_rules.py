"""Each rule: a case that must trigger and one that must stay quiet."""

import pytest

from repotruth.models import Status

from ..conftest import ids

PYPROJECT = """\
[project]
name = "demo"
version = "1.0"
requires-python = ">=3.10"
dependencies = ["requests>=2"]
[project.optional-dependencies]
dev = ["pytest"]
[project.scripts]
demo = "demo.cli:main"
"""
PKG = {
    "src/demo/__init__.py": "",
    "src/demo/cli.py": "def main(): ...\n",
    "src/demo/__main__.py": "",
}


def test_rt001_links(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "# Top\n[ok](docs/a.md) [bad](docs/zzz.md) [anchor](#top) [bad anchor](#nope)\n"
            "[cross](docs/a.md#intro) [badcross](docs/a.md#missing) [ext](https://x.org) "
            "[Case](Docs/A.md) [esc](../../etc/passwd) ![img](img/missing.png)\n",
            "docs/a.md": "# Intro\n[up](../README.md)\n",
        }
    )
    titles = ids(r, "RT001")
    assert any("docs/zzz.md" in t for t in titles)
    assert any("#nope" in t for t in titles)
    assert any("#missing" in t for t in titles)
    assert any("img/missing.png" in t for t in titles)
    assert any("outside the repository" in t for t in titles)
    case = next(f for f in r.findings if "Docs/A.md" in (f.subject or ""))
    assert any("letter case" in e.note or "Case-insensitive" in e.note for e in case.evidence)
    assert not any("docs/a.md'" in t and "does not exist" in t for t in titles)
    assert not any("#top" in t or "#intro" in t for t in titles)


def test_rt001_quiet_and_ignored_targets(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {"README.md": "[g](build/out.html) [ok](a.md)\n", "a.md": "x", ".gitignore": "build/\n"}
    )
    findings = [f for f in r.findings if f.rule_id == "RT001"]
    assert [f.status for f in findings] == [Status.WARNING]


def test_rt002_paths(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "Edit `src/app.py`, `src/missing.py`, `./nope/` , `config.yaml`, `psf/black`, "
            "`dist/out.json`, `path/to/x.py`, `os.path`, `src/`.\n",
            "src/app.py": "",
        }
    )
    f = {x.subject: x for x in r.findings if x.rule_id == "RT002"}
    assert set(f) == {"src/missing.py", "nope", "config.yaml"}
    assert f["src/missing.py"].status is Status.CONTRADICTED
    assert f["config.yaml"].status is Status.WARNING  # weak: bare file name
    assert any("generated" in n for n in r.metadata.notes)


def test_rt002_doc_relative_paths_and_ignore_subjects(audit) -> None:  # type: ignore[no-untyped-def]
    files = {
        "docs/guide.md": "See `images/pic.png` and `src/zzz.py`.\n",
        "docs/images/pic.png": "",
        "src/a.py": "",
    }
    r = audit(files)
    assert [f.subject for f in r.findings if f.rule_id == "RT002"] == ["src/zzz.py"]
    r2 = audit(files, '[rules.RT002]\nignore_subjects = ["src/zzz.py"]\n')
    assert not [f for f in r2.findings if f.rule_id == "RT002"]


@pytest.mark.parametrize(
    ("claim", "expected"),
    [
        ("Requires Python 3.8+.", Status.CONTRADICTED),
        ("Python >= 3.10", Status.VERIFIED),
        ("Works on Python 3.12 or higher", Status.WARNING),
        ("Python 3.9 and above", Status.CONTRADICTED),
    ],
)
def test_rt003_python_versions(audit, claim: str, expected: Status) -> None:  # type: ignore[no-untyped-def]
    r = audit({"README.md": f"{claim}\n", "pyproject.toml": PYPROJECT, **PKG})
    assert [f.status for f in r.findings if f.rule_id == "RT003"] == [expected]


def test_rt003_unverifiable_without_declaration_and_badge(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit({"README.md": "![py](https://img.shields.io/badge/python-3.9%2B-blue)\n", "a.py": ""})
    [f] = [x for x in r.findings if x.rule_id == "RT003"]
    assert f.status is Status.UNVERIFIABLE and f.severity.value == "LOW"


def test_rt004_install_commands(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "```bash\npip install -r requirements.txt\npip install -r missing.txt\n"
            "pip install -e .[dev]\npip install .[docs]\ncd sub && pip install ./sub\n```\n",
            "requirements.txt": "requests\n",
            "pyproject.toml": PYPROJECT,
            "sub/readme.txt": "x",
            **PKG,
        }
    )
    by = {f.subject: f for f in r.findings if f.rule_id == "RT004"}
    assert by["-r requirements.txt"].status is Status.VERIFIED
    assert by["-r missing.txt"].status is Status.CONTRADICTED
    assert by[".[dev]"].status is Status.VERIFIED
    assert by[".[docs]"].status is Status.CONTRADICTED
    assert by["./sub"].status is Status.CONTRADICTED  # no packaging metadata


def test_rt004_extras_unknown_for_dynamic_setup_py(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "```\n$ pip install .[x]\n```\n",
            "setup.py": "from setuptools import setup\nsetup(name='a', extras_require=load())\n",
        }
    )
    [f] = [x for x in r.findings if x.rule_id == "RT004"]
    assert f.status is Status.UNVERIFIABLE


def test_rt005_invalid_requirement(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit({"requirements.txt": "requests\nnot a req!!\n", "README.md": "x"})
    [f] = [x for x in r.findings if x.rule_id == "RT005"]
    assert (f.status, f.file, f.line) == (Status.ERROR, "requirements.txt", 2)


def test_rt006_missing_manifest(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit({"README.md": "# x\n", "app.py": "print(1)\n"})
    assert ids(r, "RT006") == ["No dependency manifest found"]
    ok = audit({"README.md": "# x\n", "app.py": "", "requirements.txt": "a\n"})
    assert not ids(ok, "RT006")
    none = audit({"README.md": "# docs only\n"})
    assert next(o for o in none.rules if o.rule_id == "RT006").status == "not_applicable"


def test_rt007_local_dependencies(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "requirements.txt": "-r base.txt\n-r ../outside.txt\n-e ./libs/core\n./vendor/x\nname @ file:./v/name\nrequests\n",
            "base.txt": "a\n",
            "README.md": "x",
            "pyproject.toml": '[project]\nname="d"\n[tool.uv.sources]\nz = { path = "libs/z" }\n',
        }
    )
    c = [f for f in r.findings if f.rule_id == "RT007"]
    subjects = {f.subject: f.status for f in c}
    assert subjects["./libs/core"] is Status.CONTRADICTED
    assert subjects["./vendor/x"] is Status.CONTRADICTED
    assert subjects["libs/z"] is Status.CONTRADICTED
    assert subjects["../outside.txt"] is Status.WARNING
    assert "base.txt" not in subjects


def test_rt008_unanalyzable_files(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "pyproject.toml": "[project\n",
            "config.yaml": "a: [",
            "data.json": "{",
            "tox.ini": "no header\n",
            "README.md": "x",
            "big.json": '{"a": "' + "x" * 200 + '"}',
        },
        "[audit]\nmax_file_size_mb = 0.0001\n",
    )
    kinds = {f.file: f.title for f in r.findings if f.rule_id == "RT008"}
    assert set(kinds) >= {"pyproject.toml", "config.yaml", "data.json", "tox.ini", "big.json"}
    assert "too_large" in kinds["big.json"] and all(
        f.status is Status.ERROR for f in r.findings if f.rule_id == "RT008"
    )


def test_rt009_documented_config_keys(audit) -> None:  # type: ignore[no-untyped-def]
    readme = (
        'Configure in `pyproject.toml`:\n\n```toml\n[project]\nname = "x"\n```\n\n'
        "Or in pyproject.toml:\n\n```toml\n[tool.demo]\nlevel = 1\n```\n"
    )
    r = audit({"README.md": readme, "pyproject.toml": PYPROJECT, **PKG})
    got = {f.status for f in r.findings if f.rule_id == "RT009"}
    assert got == {Status.VERIFIED, Status.WARNING}
    warn = next(f for f in r.findings if f.rule_id == "RT009" and f.status is Status.WARNING)
    assert "tool.demo" in warn.observed and warn.confidence.value == "LOW"


def test_rt010_test_commands(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "```\npytest tests/missing\ntox\nmake test\nmake lint\nnox\n```\n",
            "Makefile": "test:\n\tpytest\n",
            "pyproject.toml": PYPROJECT,
            **PKG,
        }
    )
    c = {(f.subject, f.status) for f in r.findings if f.rule_id == "RT010"}
    assert ("tests/missing", Status.CONTRADICTED) in c
    assert ("tox", Status.CONTRADICTED) in c
    assert ("lint", Status.CONTRADICTED) in c
    assert ("nox", Status.CONTRADICTED) in c
    assert not any(s == "test" for s, _ in c)


def test_rt010_pytest_not_declared(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit({"README.md": "Run `pytest`.\n", "requirements.txt": "requests\n"})
    [f] = [x for x in r.findings if x.rule_id == "RT010"]
    assert f.status is Status.WARNING
    ok = audit({"README.md": "Run `pytest`.\n", "requirements.txt": "pytest\n"})
    assert not ids(ok, "RT010")


def test_rt011_cli_commands(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "```bash\ndemo run\ndemo2 go\npython -m demo\npython -m demoz\npython tools/x.py\npython -m pip --version\n```\n",
            "pyproject.toml": PYPROJECT,
            **PKG,
        }
    )
    c = {f.subject: f.status for f in r.findings if f.rule_id == "RT011"}
    assert c["demo"] is Status.VERIFIED
    assert c["tools/x.py"] is Status.CONTRADICTED
    assert "demo2" not in c and "demoz" not in c  # not the project's own name


def test_rt011_missing_script_and_main(audit) -> None:  # type: ignore[no-untyped-def]
    files = {
        "README.md": "```bash\ndemo run\npython -m demo\n```\n",
        "pyproject.toml": '[project]\nname="demo"\n',
        "src/demo/__init__.py": "",
    }
    r = audit(files)
    titles = ids(r, "RT011", "CONTRADICTED")
    assert any("not a declared console script" in t for t in titles)
    assert any("no __main__.py" in t for t in titles)


def test_rt012_documented_pins(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "```\npip install requests==1.0\npip install pytest==8.0\npip install requests==2.0\n```\n",
            "pyproject.toml": PYPROJECT,
            **PKG,
        }
    )
    c = [(f.subject, f.status) for f in r.findings if f.rule_id == "RT012"]
    assert c.count(("requests", Status.CONTRADICTED)) >= 2  # vs manifest, and docs-vs-docs
    assert any("different versions" in t for t in ids(r, "RT012"))


def test_rt012_verified_pin(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {"README.md": "```\npip install requests==2.5\n```\n", "pyproject.toml": PYPROJECT, **PKG}
    )
    assert [f.status for f in r.findings if f.rule_id == "RT012"] == [Status.VERIFIED]


def test_rt013_manifest_conflicts(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "requirements.txt": "requests==1.0\npytest==9.0\nflask ; python_version<'3'\n",
            "pyproject.toml": PYPROJECT.replace(">=3.10", ">=3.9")
            + 'classifiers = ["Programming Language :: Python :: 3.8"]\n',
            "setup.cfg": "[options]\npython_requires = >=3.11\n",
            "README.md": "x",
        }
    )
    t = ids(r, "RT013")
    assert any("requests" in x for x in t)
    assert any("Python constraints differ" in x for x in t)
    assert not any("pytest" in x for x in t)


def test_rt013_classifier_vs_requires_python(audit) -> None:  # type: ignore[no-untyped-def]
    text = PYPROJECT.replace(
        'requires-python = ">=3.10"',
        'requires-python = ">=3.10"\nclassifiers = ["Programming Language :: Python :: 3.8"]',
    )
    r = audit({"pyproject.toml": text, "README.md": "x", **PKG})
    assert any("Classifier" in t for t in ids(r, "RT013", "WARNING"))


def test_rt014_metadata_references(audit) -> None:  # type: ignore[no-untyped-def]
    text = PYPROJECT.replace(
        'version = "1.0"', 'version = "1.0"\nreadme = "NOPE.md"\nlicense = {file = "LICENSE"}'
    )
    r = audit({"pyproject.toml": text, "README.md": "x", "src/demo/__init__.py": ""})
    titles = ids(r, "RT014")
    assert any("NOPE.md" in t for t in titles)
    assert any("LICENSE" in t for t in titles)
    assert any("demo.cli" in t for t in titles)
    ok = audit({"pyproject.toml": PYPROJECT, "README.md": "x", **PKG})
    assert not ids(ok, "RT014")


def test_rt014_no_readme_and_unsupported_layout(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit({"app.py": "", "pyproject.toml": "[tool.black]\nline-length = 88\n"})
    titles = ids(r, "RT014")
    assert "No README found at the repository root" in titles
    assert "pyproject.toml has no [project] table" in titles


def test_rt015_obsolete_commands(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit({"README.md": "```\npython setup.py install\neasy_install foo\npython2 x.py\n```\n"})
    assert len([f for f in r.findings if f.rule_id == "RT015"]) == 3


def test_clean_repository_has_no_failures(audit) -> None:  # type: ignore[no-untyped-def]
    r = audit(
        {
            "README.md": "# Demo\nRequires Python 3.10+. See [docs](docs/a.md).\n```bash\npip install -e .[dev]\ndemo --help\n```\n",
            "docs/a.md": "# A\n",
            "pyproject.toml": PYPROJECT,
            **PKG,
        }
    )
    assert r.summary.passed, [f.title for f in r.findings if f.status is not Status.VERIFIED]


def test_rule_selection_and_overrides(audit) -> None:  # type: ignore[no-untyped-def]
    files = {"README.md": "[bad](nope.md) `src/zzz.py`\n"}
    only = audit(files, only=["RT001"])
    assert {f.rule_id for f in only.findings} == {"RT001"}
    assert next(o for o in only.rules if o.rule_id == "RT002").status == "disabled"
    skipped = audit(files, skip=["RT001"])
    assert "RT001" not in {f.rule_id for f in skipped.findings}
    off = audit(files, "[rules]\nbroken_internal_links = false\n")
    assert "RT001" not in {f.rule_id for f in off.findings}
    sev = audit(files, '[rules.RT001]\nseverity = "LOW"\nignore_paths = []\n')
    assert next(f for f in sev.findings if f.rule_id == "RT001").severity.value == "LOW"
    ignored = audit(files, '[rules.RT001]\nignore_paths = ["README.*"]\n')
    assert "RT001" not in {f.rule_id for f in ignored.findings}
    with pytest.raises(Exception, match="unknown rule"):
        audit(files, only=["RT777"])


def test_findings_are_deterministic_and_ids_unique(audit) -> None:  # type: ignore[no-untyped-def]
    files = {"README.md": "[a](x.md) [b](y.md)\n`src/q.py` `src/r.py`\n"}
    a, b = audit(files), audit(files)
    assert [f.id for f in a.findings] == [f.id for f in b.findings]
    assert len({f.id for f in a.findings}) == len(a.findings)
