"""Standalone, offline HTML reporter.

Safety properties: Jinja2 autoescaping is on for every repository-derived
value; the page loads nothing external; and a Content-Security-Policy meta tag
allows only the two inline blocks shipped with RepoTruth (identified by hash),
so even a hypothetical escaping bug could not run injected script.
"""

import base64
import hashlib
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape

from repotruth.models.report import AuditReport

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def _csp_hash(content: str) -> str:
    digest = hashlib.sha256(content.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def render_html(report: AuditReport) -> str:
    """Render ``report`` as a self-contained HTML document."""
    env = Environment(
        loader=FileSystemLoader(_TEMPLATE_DIR),
        autoescape=select_autoescape(enabled_extensions=("j2", "html"), default=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    css = (_TEMPLATE_DIR / "report.css").read_text(encoding="utf-8")
    js = (_TEMPLATE_DIR / "report.js").read_text(encoding="utf-8")
    return env.get_template("report.html.j2").render(
        report=report, css=css, js=js, css_hash=_csp_hash(css), js_hash=_csp_hash(js)
    )
