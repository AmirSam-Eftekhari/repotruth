from pathlib import Path

import pytest

from repotruth.exceptions import FileTooLargeError, PathSecurityError, UnreadableFileError
from repotruth.security.files import decode_text, read_bytes_limited
from repotruth.security.paths import (
    DestinationKind,
    classify_destination,
    is_within,
    resolve_reference,
    safe_join,
)
from repotruth.security.redact import REDACTED, redact_text


@pytest.mark.parametrize(
    ("dest", "kind"),
    [
        ("https://x.org/a", DestinationKind.EXTERNAL),
        ("mailto:a@b.c", DestinationKind.EXTERNAL),
        ("//cdn.example.com/x", DestinationKind.EXTERNAL),
        ("#section", DestinationKind.ANCHOR),
        ("docs/a.md#x", DestinationKind.PATH),
        ("C:\\Windows\\x", DestinationKind.OS_ABSOLUTE),
        ("", DestinationKind.EMPTY),
        ("a\x00b", DestinationKind.INVALID),
        ("a%00b", DestinationKind.INVALID),
        ("<docs/my file.md>", DestinationKind.PATH),
    ],
)
def test_classify_destination(dest: str, kind: DestinationKind) -> None:
    assert classify_destination(dest).kind is kind


def test_destination_parts() -> None:
    d = classify_destination("docs%20x/a.md?raw=1#Sec")
    assert (d.path, d.fragment) == ("docs x/a.md", "Sec")
    assert classify_destination("/docs/a.md").root_relative
    assert classify_destination("docs\\a.md").path == "docs/a.md"


@pytest.mark.parametrize(
    ("base", "ref", "expected"),
    [
        ("docs", "../README.md", "README.md"),
        ("docs", "./a/./b.md", "docs/a/b.md"),
        ("", "../x", None),
        ("docs", "../../x", None),
        ("a/b", "../../c", "c"),
        ("..", "2", None),
        ("docs", "../2", "2"),
        ("docs", "../../2", None),
    ],
)
def test_resolve_reference(base: str, ref: str, expected: str | None) -> None:
    result = resolve_reference(base, ref)
    assert result.rel == expected
    assert result.escapes_root is (expected is None)


def test_safe_join_rejects_traversal(tmp_path: Path) -> None:
    assert safe_join(tmp_path, "a/b.txt") == tmp_path / "a" / "b.txt"
    for bad in ("../x", "a/../../x", "/etc/passwd", "C:\\x", "", "a\x00b"):
        with pytest.raises(PathSecurityError):
            safe_join(tmp_path, bad)


def test_is_within(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    assert is_within(tmp_path, tmp_path / "a")
    assert not is_within(tmp_path / "a", tmp_path)


def test_read_bytes_limited(tmp_path: Path) -> None:
    f = tmp_path / "f.txt"
    f.write_bytes(b"abcdef")
    assert read_bytes_limited(f, 6) == b"abcdef"
    with pytest.raises(FileTooLargeError):
        read_bytes_limited(f, 5)
    with pytest.raises(UnreadableFileError):
        read_bytes_limited(tmp_path, 100)  # a directory
    with pytest.raises(UnreadableFileError):
        read_bytes_limited(tmp_path / "missing", 100)


def test_decode_text() -> None:
    assert decode_text(b"\xef\xbb\xbfhi") == "hi"
    assert "\ufffd" in decode_text(b"bad \xff byte")
    with pytest.raises(UnreadableFileError):
        decode_text(b"\x00\x01")


@pytest.mark.parametrize(
    "secret",
    [
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_" + "a" * 36,
        "xoxb-1234567890-abcdefghij",
        "sk-" + "A1b2" * 8,
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk",
        "Bearer abcdefghijklmnop1234",
        "https://user:p4ssw0rd@example.com/x",
        "password = hunter2hunter2",
        '"api_key": "abc123def456"',
        "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----",
    ],
)
def test_secrets_are_redacted(secret: str) -> None:
    out = redact_text(f"before {secret} after")
    assert REDACTED in out
    for fragment in ("hunter2hunter2", "p4ssw0rd", "abc123def456", "MIIE", "AKIAIOSFODNN7EXAMPLE"):
        assert fragment not in out


def test_redaction_is_idempotent_and_leaves_plain_text() -> None:
    text = "Run `pip install requests` then open docs/index.md"
    assert redact_text(text) == text
    once = redact_text("token = abcdef123456")
    assert redact_text(once) == once
