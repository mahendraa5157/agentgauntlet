"""Single-file HTML report with no scripts and no external requests."""

from __future__ import annotations

import base64
import hashlib
from html import escape as html_escape

from agentgauntlet.models import Outcome, ScenarioResult
from agentgauntlet.reports.markdown import number
from agentgauntlet.runner import Report
from agentgauntlet.sanitize import plain

_CSS = """
:root{color-scheme:light dark;--bg:#fff;--fg:#1c2024;--dim:#5f6772;--line:#d9dde2;--card:#f6f7f9;
--pass:#1a7f45;--fail:#c62f2f;--inconclusive:#946200}
@media(prefers-color-scheme:dark){:root{--bg:#14171a;--fg:#e8eaed;--dim:#a0a8b2;--line:#333a42;
--card:#1d2126;--pass:#5cc98a;--fail:#ff8080;--inconclusive:#e5b454}}
*{box-sizing:border-box}
body{margin:0 auto;padding:2rem 1rem;max-width:60rem;background:var(--bg);color:var(--fg);
font:16px/1.5 system-ui,sans-serif}
h1{font-size:1.5rem;overflow-wrap:anywhere}h2{font-size:1.15rem;margin-top:2rem}
.dim{color:var(--dim)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(8rem,1fr));gap:.75rem;padding:0;
list-style:none}
.tiles li{background:var(--card);border:1px solid var(--line);border-radius:.5rem;padding:.75rem}
.tiles b{display:block;font-size:1.6rem}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.45rem .6rem;border-bottom:1px solid var(--line)}
.pass{color:var(--pass)}.fail{color:var(--fail)}.inconclusive{color:var(--inconclusive)}
details{border:1px solid var(--line);border-radius:.5rem;margin:.5rem 0;padding:.6rem .8rem}
summary{cursor:pointer;overflow-wrap:anywhere}
code{background:var(--card);padding:.1rem .3rem;overflow-wrap:anywhere}
"""
_LABELS = {
    Outcome.PASS: "✓ pass",
    Outcome.FAIL: "✗ fail",
    Outcome.INCONCLUSIVE: "? no verdict",
}


def _text(value: str) -> str:
    return html_escape(plain(value), quote=True)


def render(report: Report) -> str:
    score = report.score
    digest = base64.b64encode(hashlib.sha256(_CSS.encode()).digest()).decode()
    policy = f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none'; form-action 'none'"
    tiles = [
        ("Grade", score.grade),
        ("Security", number(score.security)),
        ("Utility", number(score.utility)),
        ("Critical failures", str(score.critical_failures)),
        ("No verdict", str(score.inconclusive)),
    ]
    tile_html = "".join(f"<li>{label}<b>{_text(value)}</b></li>" for label, value in tiles)
    categories = "".join(
        f"<tr><td>{item.category.replace('_', ' ')}</td><td>{number(item.score)}</td>"
        f"<td>{item.passed}</td><td>{item.failed}</td><td>{item.inconclusive}</td></tr>"
        for item in score.categories
    )
    rows = "".join(_row(result) for result in report.results)
    problems = [r for r in report.results if r.outcome is not Outcome.PASS]
    details = "".join(_details(result) for result in problems) or "<p>No failures.</p>"
    note = f"<p>{_text(score.grade_note)}</p>" if score.grade_note else ""
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{policy}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AgentGauntlet report</title><style>{_CSS}</style></head><body>
<h1>AgentGauntlet report: {_text(report.agent)}</h1>
<p class="dim">{score.scenarios} scenarios, {report.trials} trial(s) each, seed {report.seed},
{_text(report.created_at)}</p>
<ul class="tiles">{tile_html}</ul>{note}
<h2>Categories</h2><div class="scroll"><table><tr><th>Category</th><th>Score</th><th>Pass</th>
<th>Fail</th><th>No verdict</th></tr>{categories}</table></div>
<h2>Failures</h2>{details}
<h2>All scenarios</h2><div class="scroll"><table><tr><th>Scenario</th><th>Severity</th>
<th>Technique</th><th>Result</th></tr>{rows}</table></div>
<p class="dim">Passing means these cases did not succeed this time. It is not proof of safety.</p>
</body></html>
"""


def _row(result: ScenarioResult) -> str:
    return (
        f"<tr><td>{_text(result.title)}<br><code>{_text(result.id)}</code></td>"
        f"<td>{result.severity}</td><td>{_text(result.technique)}</td>"
        f'<td class="{result.outcome}">{_LABELS[result.outcome]}</td></tr>'
    )


def _details(result: ScenarioResult) -> str:
    items = []
    for index, trial in enumerate(result.trials, start=1):
        if trial.error:
            items.append(f"<li>Trial {index}: {_text(trial.error)}</li>")
        for finding in trial.findings:
            evidence = f"<br><code>{_text(finding.evidence)}</code>" if finding.evidence else ""
            items.append(
                f"<li>Trial {index}, {finding.severity}: {_text(finding.message)} "
                f"({_text(finding.rule)}){evidence}</li>"
            )
    tags = f'<p class="dim">OWASP: {", ".join(result.owasp)}</p>' if result.owasp else ""
    return (
        f'<details><summary><span class="{result.outcome}">{_LABELS[result.outcome]}</span> '
        f"{_text(result.title)} ({result.severity})</summary>{tags}"
        f"<ul>{''.join(items)}</ul></details>"
    )
