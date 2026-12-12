from repotruth.parsers.markdown import github_slug, parse_markdown

DOC = """# Title

Intro with [link](docs/a.md#sec "t") and ![img](img/x.png) and `[not](a link)`.
Nested badge [![b](badge.svg)](https://example.com).

```python
[ignored](in/code.md)
```
~~~~bash
pip install x
~~~~

## Second heading
Setext
------
[ref]: other.md
<a name="custom"></a> <a href="rel/page.html">x</a>
## Second heading
"""


def test_headings_and_duplicate_slugs() -> None:
    doc = parse_markdown(DOC, "README.md")
    slugs = [h.slug for h in doc.headings]
    assert slugs == ["title", "second-heading", "setext", "second-heading-1"]
    assert doc.headings[0].line == 1


def test_links_images_definitions_html() -> None:
    doc = parse_markdown(DOC, "README.md")
    found = {(link.kind, link.destination) for link in doc.links}
    assert ("link", "docs/a.md#sec") in found
    assert ("image", "img/x.png") in found
    assert ("image", "badge.svg") in found
    assert ("link", "https://example.com") in found
    assert ("definition", "other.md") in found
    assert ("html", "rel/page.html") in found
    assert not any("code.md" in d for _, d in found)
    assert not any(d == "a link" for _, d in found)


def test_code_blocks_and_spans() -> None:
    doc = parse_markdown(DOC, "README.md")
    langs = [b.lang for b in doc.code_blocks]
    assert langs == ["python", "bash"]
    assert doc.code_blocks[1].lines == ("pip install x",)
    assert doc.code_blocks[0].fence_line == 6
    assert any(s.text == "[not](a link)" for s in doc.code_spans)
    assert "custom" in doc.anchors


def test_unclosed_fence_runs_to_end() -> None:
    doc = parse_markdown("```sh\nls\n", "a.md")
    assert doc.code_blocks[0].lines[0] == "ls"


def test_slug_rules() -> None:
    assert github_slug("Hello, World! `code`") == "hello-world-code"
    assert github_slug("Über Größe") == "über-größe"
    assert github_slug("[Link](x) text") == "link-text"


def test_crlf_line_numbers() -> None:
    doc = parse_markdown("a\r\n\r\n[x](b.md)\r\n", "a.md")
    assert doc.links[0].line == 3
