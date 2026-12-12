"""Interpretation of documented command lines (purely lexical, nothing is run)."""

import re
from dataclasses import dataclass

#: pip options that consume the following token as their value.
_PIP_VALUE_OPTIONS = frozenset(
    {
        "-i", "--index-url", "--extra-index-url", "-f", "--find-links", "-t", "--target",
        "--prefix", "--root", "--no-binary", "--only-binary", "--python", "--platform",
        "--python-version", "--implementation", "--abi", "--src", "--upgrade-strategy",
        "--progress-bar", "--cache-dir", "--log", "--proxy", "--retries", "--timeout",
        "--trusted-host", "--cert", "--client-cert", "--global-option", "--config-settings",
        "-C", "--report", "--group", "--use-feature", "--use-deprecated", "--exists-action",
    }
)  # fmt: skip
_PIP_PATH_OPTIONS = {"-r": "requirements", "--requirement": "requirements",
                     "-c": "constraints", "--constraint": "constraints",
                     "-e": "editable", "--editable": "editable"}  # fmt: skip
_PYTEST_VALUE_OPTIONS = frozenset(
    {"-k", "-m", "-c", "-p", "-o", "--cov", "--cov-report", "--rootdir", "--maxfail", "-n",
     "--junitxml", "--basetemp", "--durations", "--ignore", "--deselect", "--confcutdir",
     "--override-ini", "--import-mode", "--log-level", "--tb", "-W", "--cov-config"}
)  # fmt: skip
_EXTRAS = re.compile(r"^(?P<path>[^\[]*)\[(?P<extras>[^\]]*)\]$")
_PYTEST_PATH = re.compile(r"^(?P<path>[^:]+?)(?:::.*)?$")


@dataclass(frozen=True, slots=True)
class PipInstall:
    """A parsed ``pip install`` invocation."""

    requirements: tuple[str, ...]
    constraints: tuple[str, ...]
    editable: tuple[str, ...]
    targets: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class TestInvocation:
    """A documented way of running the project's tests."""

    tool: str  # pytest | tox | nox | make | unittest
    paths: tuple[str, ...] = ()
    make_targets: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class PythonInvocation:
    module: str | None
    script: str | None


def split_extras(target: str) -> tuple[str, tuple[str, ...]]:
    """Split ``./pkg[dev,docs]`` into ``("./pkg", ("dev", "docs"))``."""
    match = _EXTRAS.match(target)
    if not match:
        return target, ()
    extras = tuple(e.strip() for e in match.group("extras").split(",") if e.strip())
    return match.group("path"), extras


def parse_pip_install(argv: list[str]) -> PipInstall | None:
    """Parse a *normalised* argv beginning ``pip install``."""
    if len(argv) < 2 or argv[0] != "pip" or argv[1] != "install":
        return None
    reqs: list[str] = []
    cons: list[str] = []
    edits: list[str] = []
    targets: list[str] = []
    buckets = {"requirements": reqs, "constraints": cons, "editable": edits}
    args = argv[2:]
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in _PIP_PATH_OPTIONS:
            if i + 1 < len(args):
                buckets[_PIP_PATH_OPTIONS[arg]].append(args[i + 1])
            i += 2
            continue
        if arg.startswith("--") and "=" in arg:
            flag, _, value = arg.partition("=")
            if flag in _PIP_PATH_OPTIONS:
                buckets[_PIP_PATH_OPTIONS[flag]].append(value)
            i += 1
            continue
        if re.match(r"^-[rce].+", arg) and arg[:2] in _PIP_PATH_OPTIONS:
            buckets[_PIP_PATH_OPTIONS[arg[:2]]].append(arg[2:])
            i += 1
            continue
        if arg in _PIP_VALUE_OPTIONS:
            i += 2
            continue
        if arg.startswith("-"):
            i += 1
            continue
        targets.append(arg)
        i += 1
    return PipInstall(tuple(reqs), tuple(cons), tuple(edits), tuple(targets))


def parse_test_invocation(argv: list[str]) -> TestInvocation | None:
    """Recognise pytest, tox, nox, make and unittest invocations."""
    if not argv:
        return None
    exe, args = argv[0], argv[1:]
    if exe == "python" and args[:2] == ["-m", "pytest"]:
        exe, args = "pytest", args[2:]
    elif exe == "python" and args[:2] == ["-m", "unittest"]:
        return TestInvocation("unittest")
    elif exe == "python" and args[:2] == ["-m", "tox"]:
        return TestInvocation("tox")
    elif exe == "python" and args[:2] == ["-m", "nox"]:
        return TestInvocation("nox")
    if exe in ("pytest", "py.test"):
        paths: list[str] = []
        i = 0
        while i < len(args):
            arg = args[i]
            if arg in _PYTEST_VALUE_OPTIONS:
                i += 2
                continue
            if arg.startswith("-"):
                i += 1
                continue
            match = _PYTEST_PATH.match(arg)
            path = match.group("path") if match else arg
            if ("/" in path or path.endswith(".py")) and not any(ch in path for ch in "*?[]{}$<>"):
                paths.append(path)
            i += 1
        return TestInvocation("pytest", paths=tuple(paths))
    if exe == "tox":
        return TestInvocation("tox")
    if exe == "nox":
        return TestInvocation("nox")
    if exe == "make":
        targets = tuple(a for a in args if not a.startswith("-") and "=" not in a)
        return TestInvocation("make", make_targets=targets)
    return None


def parse_python_invocation(argv: list[str]) -> PythonInvocation | None:
    """Recognise ``python -m module`` and ``python script.py``."""
    if not argv or argv[0] != "python":
        return None
    args = argv[1:]
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-m" and i + 1 < len(args):
            return PythonInvocation(module=args[i + 1], script=None)
        if arg == "-c":
            return None
        if arg.startswith("-"):
            i += 1
            continue
        if arg.endswith(".py"):
            return PythonInvocation(module=None, script=arg)
        return None
    return None
