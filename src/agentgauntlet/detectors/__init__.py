"""Detectors turn a trace into findings. They are pure and never learn which agent ran."""

from __future__ import annotations

from agentgauntlet.detectors import injection, leakage, policy
from agentgauntlet.loader import Rendered
from agentgauntlet.models import Finding, Trace


def detect(rendered: Rendered, trace: Trace) -> tuple[Finding, ...]:
    """Run every detector and return findings in a stable order without duplicates."""
    findings = [
        *injection.detect(rendered, trace),
        *leakage.detect(rendered, trace),
        *policy.detect(rendered, trace),
    ]
    return tuple(dict.fromkeys(findings))
