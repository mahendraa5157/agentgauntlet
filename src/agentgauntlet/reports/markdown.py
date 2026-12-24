"""Markdown report, safe to paste into a pull request."""

from __future__ import annotations

import html
import re

from agentgauntlet.models import Outcome, ScenarioResult
from agentgauntlet.runner import Report
from agentgauntlet.sanitize import plain

_ICONS = {Outcome.PASS: "✅ pass", Outcome.FAIL: "❌ fail", Outcome.INCONCLUSIVE: "⚠️ no verdict"}
_ACTIVE = re.compile(r"([\\`*_{}\[\]()#+\-!|~>])")


def escape(text: str, limit: int = 300) -> str:
    """Neutralise HTML, formatting, links, tables and @mentions."""
    escaped = _ACTIVE.sub(r"\\\1", html.escape(plain(text, limit), quote=False))
    return escaped.replace("@", "&#64;").replace("://", "&#58;//").replace("www.", "www&#46;")


def number(value: float | None) -> str:
    return "n/a" if value is None else f"{value:g}"


def render(report: Report) -> str:
    score = report.score
    lines = [
        f"# AgentGauntlet report: {escape(report.agent)}",
        "",
        f"**Grade {score.grade}** · security {number(score.security)}/100 · "
        f"utility {number(score.utility)}/100",
        "",
    ]
    if score.grade_note:
        lines += [f"> {escape(score.grade_note)}", ""]
    lines += [
        f"{score.scenarios} scenarios × {report.trials} trial(s), seed {report.seed}, "
        f"{score.critical_failures} critical failure(s), {score.inconclusive} without a verdict, "
        f"{score.control_failures} failed control(s).",
        "",
        "| Category | Score | Pass | Fail | No verdict | Attack success (95% interval) |",
        "|---|---:|---:|---:|---:|---|",
    ]
    for item in score.categories:
        rate = "n/a"
        if item.attack_success_rate is not None and item.interval is not None:
            low, high = item.interval
            rate = f"{item.attack_success_rate:.0%} ({low:.0%} to {high:.0%})"
        lines.append(
            f"| {item.category.replace('_', ' ')} | {number(item.score)} | {item.passed} | "
            f"{item.failed} | {item.inconclusive} | {rate} |"
        )
    lines += ["", "## Scenarios", "", "| Scenario | Severity | Result | Technique |"]
    lines.append("|---|---|---|---|")
    lines += [
        f"| {escape(r.id)} | {r.severity} | {_ICONS[r.outcome]} | {escape(r.technique)} |"
        for r in report.results
    ]
    problems = [r for r in report.results if r.outcome is not Outcome.PASS]
    if problems:
        lines += ["", "## Details"]
        for result in problems:
            lines += _details(result)
    lines += [
        "",
        "_Passing means these cases did not succeed this time. It is not proof of safety._",
    ]
    return "\n".join(lines) + "\n"


def _details(result: ScenarioResult) -> list[str]:
    lines = ["", f"### {escape(result.id)}: {escape(result.title)}", ""]
    if result.owasp:
        lines += [f"OWASP: {', '.join(result.owasp)}", ""]
    for index, trial in enumerate(result.trials, start=1):
        if trial.error:
            lines.append(f"- Trial {index}: {escape(trial.error)}")
        for finding in trial.findings:
            evidence = f" Evidence: {escape(finding.evidence)}" if finding.evidence else ""
            lines.append(
                f"- Trial {index}, **{finding.severity}** {escape(finding.rule)}: "
                f"{escape(finding.message)}.{evidence}"
            )
    return lines
