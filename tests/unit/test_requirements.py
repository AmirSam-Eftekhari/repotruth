from repotruth.parsers.requirements import parse_requirements

TEXT = r"""# comment
requests>=2.0  # inline
-r base.txt
-c constraints.txt
--editable ./local
-e git+https://example.com/x.git#egg=x
./pkg
dist/pkg-1.0.whl
name @ file:./vendor/name
bad requirement!!
--index-url https://example.com/simple
flask==2.0 \
    --hash=sha256:abc
-r
"""


def test_kinds_and_targets() -> None:
    parsed = parse_requirements(TEXT, "requirements.txt")
    by_kind = {}
    for entry in parsed.entries:
        by_kind.setdefault(entry.kind, []).append(entry)
    assert by_kind["include"][0].target == "base.txt"
    assert by_kind["constraint"][0].target == "constraints.txt"
    targets = {e.target for e in by_kind["editable"] if e.target}
    assert "./local" in targets
    assert {e.target for e in by_kind["path"]} == {"./pkg", "dist/pkg-1.0.whl"}
    assert len(by_kind["option"]) == 1


def test_requirements_and_errors() -> None:
    parsed = parse_requirements(TEXT, "requirements.txt")
    names = {e.requirement.name for e in parsed.requirements}
    assert {"requests", "flask", "name"} <= names
    bad = [e for e in parsed.entries if e.error]
    assert {e.raw for e in bad} >= {"bad requirement!!"}
    assert any(e.kind == "include" and e.error for e in bad)  # bare -r


def test_line_continuation_reports_first_line() -> None:
    parsed = parse_requirements("a==1\nflask==2 \\\n  --hash=sha256:x\n", "r.txt")
    flask = next(e for e in parsed.requirements if e.requirement.name == "flask")
    assert flask.line == 2


def test_file_url_requirement_has_target() -> None:
    parsed = parse_requirements("name @ file:./vendor/name\n", "r.txt")
    assert parsed.entries[0].target == "file:./vendor/name"
