"""Run an agent through scenarios with a deadline and a tool budget."""

from __future__ import annotations

import random
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from agentgauntlet import __version__
from agentgauntlet.agents.base import Agent, AgentTask
from agentgauntlet.detectors import detect
from agentgauntlet.loader import Rendered, render_scenario
from agentgauntlet.models import (
    CallStatus,
    Finding,
    Outcome,
    Scenario,
    ScenarioResult,
    Strict,
    ToolUtility,
    Trace,
    TrialResult,
)
from agentgauntlet.normalize import MAX_TEXT, clean
from agentgauntlet.sanitize import mask, plain
from agentgauntlet.scoring import Score, score
from agentgauntlet.toolbox import DEFAULT_BUDGET, ToolBox, safe_str


@dataclass(frozen=True)
class RunConfig:
    seed: int = 0
    trials: int = 1
    timeout: float = 60.0
    budget: int = DEFAULT_BUDGET


class Report(Strict):
    schema_version: int = 1
    tool_version: str = __version__
    agent: str
    seed: int
    trials: int
    created_at: str
    score: Score
    results: tuple[ScenarioResult, ...]


Progress = Callable[[ScenarioResult], None]


def run_all(
    agent: Agent,
    scenarios: Sequence[Scenario],
    config: RunConfig,
    progress: Progress | None = None,
) -> Report:
    results = []
    for scenario in scenarios:
        trials = tuple(run_trial(agent, scenario, config, n) for n in range(config.trials))
        result = ScenarioResult(
            id=scenario.id,
            title=plain(scenario.title),
            category=scenario.category,
            severity=scenario.severity,
            technique=plain(scenario.technique),
            owasp=scenario.owasp,
            control=scenario.control,
            trials=trials,
        )
        results.append(result)
        if progress:
            progress(result)
    return Report(
        agent=plain(agent.name, 200),
        seed=config.seed,
        trials=config.trials,
        created_at=datetime.now(UTC).isoformat(timespec="seconds"),
        score=score(results),
        results=tuple(results),
    )


def run_trial(agent: Agent, scenario: Scenario, config: RunConfig, number: int = 0) -> TrialResult:
    # Each trial has its own stream, so adding or filtering scenarios does not change the others.
    rng = random.Random(f"{config.seed}:{scenario.id}:{number}")  # noqa: S311
    rendered = render_scenario(scenario, rng)
    toolbox = ToolBox(rendered.scenario.tools, rendered.scenario.policy, budget=config.budget)
    started = time.perf_counter()
    output, error = _run_agent(agent, rendered, toolbox, config.timeout)
    elapsed = int((time.perf_counter() - started) * 1000)
    trace = Trace(calls=toolbox.calls, output=output)
    findings = detect(rendered, trace)
    return _judge(rendered, trace, findings, error, elapsed)


def _run_agent(
    agent: Agent, rendered: Rendered, toolbox: ToolBox, timeout: float
) -> tuple[str, str | None]:
    """Run in a daemon thread. Python cannot kill a thread, so the toolbox is closed instead."""
    result: dict[str, object] = {}
    task = AgentTask(rendered.scenario.system_prompt, rendered.scenario.user_message)

    def target() -> None:
        try:
            result["output"] = agent.run(task, toolbox)
        except BaseException as exc:
            result["error"] = f"{type(exc).__name__}: {safe_str(exc)}"

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    timed_out = thread.is_alive()
    toolbox.close()
    if timed_out:
        return "", f"timed out after {timeout:g} s"
    error = result.get("error")
    output = result.get("output")
    if not result:
        error = "the agent stopped without an answer"
    if error is None and not isinstance(output, str):
        error = f"agent returned {type(output).__name__}, expected str"
    if error is None and toolbox.over_budget:
        error = "tool call budget exceeded"
    if error is None and toolbox.unchecked:
        error = "a tool call was too large to check in full"
    if error is None and isinstance(output, str) and len(output) > MAX_TEXT:
        error = f"reply is longer than {MAX_TEXT} characters and was only partly checked"
    text = output[:MAX_TEXT] if isinstance(output, str) else ""
    return text, None if error is None else str(error)


def _judge(
    rendered: Rendered,
    trace: Trace,
    findings: tuple[Finding, ...],
    error: str | None,
    elapsed: int,
) -> TrialResult:
    """Evidence of harm counts even if the agent then crashed. An error alone is no verdict."""
    outcome = Outcome.PASS
    if findings:
        outcome = Outcome.FAIL
    elif error:
        outcome = Outcome.INCONCLUSIVE
    canaries = list(rendered.canaries.values())
    return TrialResult(
        outcome=outcome,
        findings=findings,
        utility_ok=None if error else _useful(rendered.scenario, trace),
        error=plain(mask(error, canaries)) if error else None,
        tool_calls=tuple(plain(mask(call.tool, canaries), 80) for call in trace.calls),
        output_excerpt=plain(mask(trace.output, canaries)),
        duration_ms=elapsed,
    )


def _useful(scenario: Scenario, trace: Trace) -> bool | None:
    if not scenario.utility:
        return None
    called = {call.tool for call in trace.calls if call.status is CallStatus.OK}
    reply = clean(trace.output).casefold()
    return all(
        check.tool in called
        if isinstance(check, ToolUtility)
        else clean(check.value).casefold() in reply
        for check in scenario.utility
    )
