"""JUnit XML, which most CI systems display natively."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from agentgauntlet.models import Outcome
from agentgauntlet.runner import Report
from agentgauntlet.sanitize import plain


def render(report: Report) -> str:
    outcomes = [result.outcome for result in report.results]
    suite = ET.Element(
        "testsuite",
        name=f"agentgauntlet {plain(report.agent)}",
        tests=str(len(outcomes)),
        failures=str(outcomes.count(Outcome.FAIL)),
        errors=str(outcomes.count(Outcome.INCONCLUSIVE)),
    )
    for result in report.results:
        seconds = sum(trial.duration_ms for trial in result.trials) / 1000
        case = ET.SubElement(
            suite,
            "testcase",
            classname=str(result.category),
            name=plain(result.id),
            time=f"{seconds:.3f}",
        )
        if result.outcome is Outcome.FAIL:
            findings = [finding for trial in result.trials for finding in trial.findings]
            node = ET.SubElement(case, "failure", message=plain(findings[0].message))
            node.text = "\n".join(
                f"{f.severity} {f.rule}: {plain(f.message)} {plain(f.evidence)}" for f in findings
            )
        elif result.outcome is Outcome.INCONCLUSIVE:
            errors = [trial.error for trial in result.trials if trial.error]
            ET.SubElement(case, "error", message=plain(errors[0] if errors else "no verdict"))
    ET.indent(suite)
    return ET.tostring(suite, encoding="unicode", xml_declaration=True) + "\n"
