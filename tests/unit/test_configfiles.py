import pytest

from repotruth.exceptions import ParseError
from repotruth.parsers import detect_format, flatten_keys, parse_config


@pytest.mark.parametrize(
    ("name", "fmt"),
    [
        ("a.toml", "toml"),
        ("x/b.YML", "yaml"),
        ("c.json", "json"),
        ("tox.ini", "ini"),
        ("setup.cfg", "ini"),
        ("d.txt", None),
    ],
)
def test_detect_format(name: str, fmt: str | None) -> None:
    assert detect_format(name) == fmt


def test_each_format_parses() -> None:
    assert parse_config("[a]\nb = 1\n", "toml") == {"a": {"b": 1}}
    assert parse_config("a:\n  b: 1\n", "yaml") == {"a": {"b": 1}}
    assert parse_config('{"a": {"b": 1}}', "json") == {"a": {"b": 1}}
    assert parse_config("[a]\nb = 1\n", "ini") == {"a": {"b": "1"}}


@pytest.mark.parametrize(
    ("text", "fmt"),
    [("[a\n", "toml"), ("a: [\n", "yaml"), ("{", "json"), ("key = value\n", "ini")],
)
def test_invalid_input_raises_parse_error(text: str, fmt: str) -> None:
    with pytest.raises(ParseError):
        parse_config(text, fmt)


def test_error_message_never_contains_source_text() -> None:
    secret = "hunter2-very-secret"
    with pytest.raises(ParseError) as err:
        parse_config(f"password: {secret}\n  bad: [", "yaml")
    assert secret not in str(err.value)


def test_yaml_alias_bomb_is_refused() -> None:
    text = "a: &a [x]\n" + "".join(f"k{i}: *a\n" for i in range(200))
    with pytest.raises(ParseError, match="aliases"):
        parse_config(text, "yaml")


def test_deeply_nested_json_is_rejected_cleanly() -> None:
    with pytest.raises(ParseError):
        parse_config("[" * 100000 + "]" * 100000, "json")


def test_flatten_keys() -> None:
    assert flatten_keys({"a": {"b": 1, "c": {"d": 2}}, "e": [1]}) == {
        "a",
        "a.b",
        "a.c",
        "a.c.d",
        "e",
    }
