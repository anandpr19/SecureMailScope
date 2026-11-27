"""HTML report rendering.

Jinja2 autoescaping is on for every rendered value. Packet-derived strings -
banners, capability tokens, SNI, certificate subjects - reach the template as
plain text and are HTML-escaped at render time, so embedded markup or script
in a hostile capture is displayed literally and never executed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

TEMPLATE_DIR = Path(__file__).parent / "templates"

_environment = Environment(
    loader=FileSystemLoader(TEMPLATE_DIR),
    autoescape=select_autoescape(enabled_extensions=("j2", "html"), default_for_string=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def render_html(report: dict[str, Any]) -> str:
    template = _environment.get_template("report.html.j2")
    return template.render(report=report)
