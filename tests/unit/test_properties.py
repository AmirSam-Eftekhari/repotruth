"""Property-based tests (skipped when Hypothesis is not installed)."""

import pytest

hypothesis = pytest.importorskip("hypothesis")
from hypothesis import given, settings  # noqa: E402
from hypothesis import strategies as st  # noqa: E402

from repotruth.parsers.markdown import parse_markdown  # noqa: E402
from repotruth.parsers.requirements import parse_requirements  # noqa: E402
from repotruth.security.paths import classify_destination, resolve_reference  # noqa: E402
from repotruth.security.redact import redact_text  # noqa: E402
from repotruth.utils.shellparse import tokenize  # noqa: E402

text = st.text(max_size=400)


@settings(max_examples=150, deadline=None)
@given(text)
def test_markdown_parser_never_raises_and_lines_are_valid(s: str) -> None:
    doc = parse_markdown(s, "x.md")
    n = len(doc.lines)
    assert all(1 <= link.line <= n for link in doc.links)
    assert all(1 <= h.line <= n for h in doc.headings)


@settings(max_examples=150, deadline=None)
@given(text)
def test_requirements_parser_never_raises(s: str) -> None:
    parse_requirements(s, "r.txt")


@settings(max_examples=200, deadline=None)
@given(st.text(alphabet="ab./\\%2e ", max_size=40), st.text(alphabet="ab./", max_size=20))
def test_resolved_paths_never_escape_root(ref: str, base: str) -> None:
    dest = classify_destination(ref)
    if dest.path:
        result = resolve_reference(base.strip("/"), dest.path, root_relative=dest.root_relative)
        if result.rel is not None:
            assert ".." not in result.rel.split("/") and not result.rel.startswith("/")


@settings(max_examples=150, deadline=None)
@given(text)
def test_redaction_is_idempotent(s: str) -> None:
    once = redact_text(s)
    assert redact_text(once) == once


@settings(max_examples=150, deadline=None)
@given(text)
def test_tokenizer_never_raises(s: str) -> None:
    tokenize(s)
