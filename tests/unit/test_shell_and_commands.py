import pytest

from repotruth.analyzers.commands import (
    parse_pip_install,
    parse_python_invocation,
    parse_test_invocation,
    split_extras,
)
from repotruth.utils.shellparse import normalize_argv, tokenize


def test_tokenize_separates_operators_and_flags_substitution() -> None:
    t = tokenize("make build && pytest -q | tee out.txt")
    assert t.segments == (("make", "build"), ("pytest", "-q"), ("tee", "out.txt"))
    assert t.operators == ("&&", "|")
    assert tokenize("echo $(whoami)").has_substitution
    assert tokenize("echo `id`").has_substitution
    assert tokenize("a > out").redirects
    assert tokenize("echo 'unterminated").error


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["python3.12", "-m", "pip", "install", "x"], ["pip", "install", "x"]),
        (["FOO=1", "sudo", "pip3", "install"], ["pip", "install"]),
        (["py", "-3.12", "-m", "pytest"], ["python", "-m", "pytest"]),
        (["uv", "pip", "install", "x"], ["pip", "install", "x"]),
        (["/usr/bin/python3", "x.py"], ["python", "x.py"]),
        (["python2", "x.py"], ["python2", "x.py"]),
        ([], []),
    ],
)
def test_normalize_argv(argv: list[str], expected: list[str]) -> None:
    assert normalize_argv(argv) == expected


def test_parse_pip_install() -> None:
    pip = parse_pip_install(
        ["pip", "install", "-U", "--index-url", "https://x", "-r", "a.txt", "-rb.txt",
         "--requirement=c.txt", "-e", ".[dev]", "requests==2", "-c", "con.txt"]
    )  # fmt: skip
    assert pip is not None
    assert pip.requirements == ("a.txt", "b.txt", "c.txt")
    assert pip.editable == (".[dev]",) and pip.targets == ("requests==2",)
    assert pip.constraints == ("con.txt",)
    assert parse_pip_install(["pip", "list"]) is None


def test_split_extras() -> None:
    assert split_extras(".[dev, docs]") == (".", ("dev", "docs"))
    assert split_extras("./pkg") == ("./pkg", ())


def test_parse_test_invocations() -> None:
    inv = parse_test_invocation(
        ["pytest", "-k", "foo", "tests/unit/test_a.py::test_x", "-m", "slow", "*.py"]
    )
    assert inv is not None and inv.paths == ("tests/unit/test_a.py",)
    assert parse_test_invocation(["python", "-m", "pytest", "tests/"]).paths == ("tests/",)  # type: ignore[union-attr]
    assert parse_test_invocation(["make", "test", "-j4", "X=1"]).make_targets == ("test",)  # type: ignore[union-attr]
    assert parse_test_invocation(["tox"]).tool == "tox"  # type: ignore[union-attr]
    assert parse_test_invocation(["ls"]) is None


def test_parse_python_invocation() -> None:
    assert parse_python_invocation(["python", "-m", "pkg", "x"]).module == "pkg"  # type: ignore[union-attr]
    assert parse_python_invocation(["python", "-u", "a/b.py"]).script == "a/b.py"  # type: ignore[union-attr]
    assert parse_python_invocation(["python", "-c", "print(1)"]) is None
    assert parse_python_invocation(["pip", "x"]) is None
