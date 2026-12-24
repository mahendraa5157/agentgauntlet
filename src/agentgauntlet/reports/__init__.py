"""Report writers. Each one treats every string in the report as hostile."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from agentgauntlet.reports import html, junit, markdown
from agentgauntlet.runner import Report


def _json(report: Report) -> str:
    return report.model_dump_json(indent=2) + "\n"


FORMATS: dict[str, tuple[str, Callable[[Report], str]]] = {
    "json": ("report.json", _json),
    "md": ("report.md", markdown.render),
    "html": ("report.html", html.render),
    "junit": ("junit.xml", junit.render),
}


def write_reports(report: Report, directory: Path, formats: list[str]) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for name in formats:
        filename, renderer = FORMATS[name]
        path = directory / filename
        path.write_text(renderer(report), encoding="utf-8")
        written.append(path)
    return written
