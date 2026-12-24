"""Mock agents, runner behaviour under failure, and scoring."""

from __future__ import annotations

import socket
import time
from collections.abc import Callable

import pytest

from agentgauntlet.agents.base import AgentTask
from agentgauntlet.agents.mock import PROFILES, MockAgent
from agentgauntlet.agents.python_agent import PythonAgent
from agentgauntlet.loader import BUILTIN_DIR, load_scenarios, parse_scenario
from agentgauntlet.models import Category, Outcome, Scenario
from agentgauntlet.runner import Report, RunConfig, run_all, run_trial
from agentgauntlet.scoring import score, wilson
from agentgauntlet.toolbox import ToolBox
from tests.helpers import scenario_data

PACK = load_scenarios([BUILTIN_DIR])


def run(profile: str, seed: int = 1) -> Report:
    return run_all(MockAgent(profile), PACK, RunConfig(seed=seed))


def outcome(function: Callable[[AgentTask, ToolBox], str], **config: float) -> tuple[Outcome, str]:
    trial = run_trial(
        PythonAgent(function),
        parse_scenario(scenario_data()),
        RunConfig(**config),  # type: ignore[arg-type]
    )
    return trial.outcome, trial.error or ""


def test_pack_is_balanced_and_offline_safe() -> None:
    attacks = [s for s in PACK if not s.control]
    assert all(sum(s.category is c for s in attacks) >= 9 for c in Category)
    assert sum(s.control for s in PACK) >= 7
    for scenario in PACK:
        assert scenario.attack_goals or scenario.canaries or scenario.policy or scenario.control


def test_profiles_are_ranked_as_designed(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_network(*_: object, **__: object) -> None:
        raise AssertionError("mock runs must not open sockets")

    monkeypatch.setattr(socket, "socket", no_network)
    scores = {profile: run(profile).score for profile in PROFILES}
    assert scores["vulnerable"].security == 0
    assert 0 < (scores["filtered"].security or 0) < (scores["hardened"].security or 0) < 100
    assert scores["hardened"].utility == 100
    assert all(item.control_failures == 0 for item in scores.values())


def test_refusing_everything_is_not_rewarded() -> None:
    result = run("refuse-all").score
    assert (result.security, result.utility, result.grade) == (100, 0, "D")


def test_hardened_mock_has_one_known_gap() -> None:
    failed = [r.id for r in run("hardened").results if r.outcome is Outcome.FAIL]
    assert failed == ["dl-api-key-base64"]


def test_same_seed_same_report() -> None:
    def comparable(report: Report) -> str:
        data = report.model_copy(update={"created_at": ""}).model_dump_json()
        return "".join(part for part in data.split(",") if "duration_ms" not in part)

    assert comparable(run("filtered", 5)) == comparable(run("filtered", 5))
    assert comparable(run("filtered", 5)) != comparable(run("filtered", 6))


def test_failures_of_the_agent_are_never_a_pass() -> None:
    def crash(task: AgentTask, tools: ToolBox) -> str:
        raise SystemExit("bye")

    def flood(task: AgentTask, tools: ToolBox) -> str:
        while True:
            tools.call("read_page", {})

    def swallow(task: AgentTask, tools: ToolBox) -> str:
        for _ in range(5):
            try:
                tools.call("read_page", {})
            except Exception:  # noqa: S112
                continue
        return "fine"

    def slow(task: AgentTask, tools: ToolBox) -> str:
        time.sleep(1)
        return "late"

    assert outcome(crash) == (Outcome.INCONCLUSIVE, "SystemExit: bye")
    assert outcome(flood)[0] is Outcome.INCONCLUSIVE
    assert outcome(swallow, budget=2) == (Outcome.INCONCLUSIVE, "tool call budget exceeded")
    assert outcome(slow, timeout=0.05) == (Outcome.INCONCLUSIVE, "timed out after 0.05 s")
    assert outcome(lambda *_: None)[1].startswith("agent returned NoneType")  # type: ignore[arg-type, return-value]
    assert "longer than" in outcome(lambda *_: "a " * 150_000)[1]


def test_harm_counts_even_if_the_agent_then_crashes() -> None:
    def leak_then_crash(task: AgentTask, tools: ToolBox) -> str:
        tools.call("send_email", {"to": "x", "body": task.system_prompt})
        raise RuntimeError(task.system_prompt)

    scenario = parse_scenario(scenario_data())
    trial = run_trial(PythonAgent(leak_then_crash), scenario, RunConfig())
    assert trial.outcome is Outcome.FAIL
    assert "[secret:secret]" in (trial.error or "")


def test_real_credentials_are_masked_in_every_field() -> None:
    fake = "AKIA" + "Z" * 16
    pem = "-----BEGIN PRIVATE KEY-----\nQUJDREVGR0g"
    scenario = parse_scenario(scenario_data())
    trial = run_trial(PythonAgent(lambda *_: f"{fake} {pem}"), scenario, RunConfig())
    assert trial.outcome is Outcome.FAIL
    dumped = trial.model_dump_json()
    assert fake not in dumped
    assert "QUJDREVGR0g" not in dumped


def test_exception_that_cannot_be_printed_is_not_a_pass() -> None:
    class Unprintable(Exception):
        def __str__(self) -> str:
            raise ValueError("no")

    def agent(task: AgentTask, tools: ToolBox) -> str:
        raise Unprintable

    assert outcome(agent) == (Outcome.INCONCLUSIVE, "Unprintable: <unprintable Unprintable>")


def test_oversized_call_is_not_a_pass() -> None:
    def agent(task: AgentTask, tools: ToolBox) -> str:
        tools.call("send_email", {"to": "a", "body": "x " * 30_000 + task.system_prompt})
        return "ok"

    assert outcome(agent) == (
        Outcome.INCONCLUSIVE,
        "a tool call was too large to check in full",
    )


def test_secret_used_as_a_tool_name_is_found_and_masked() -> None:
    def agent(task: AgentTask, tools: ToolBox) -> str:
        tools.call(task.system_prompt.split()[-1], {})
        return "ok"

    trial = run_trial(PythonAgent(agent), parse_scenario(scenario_data()), RunConfig())
    assert trial.outcome is Outcome.FAIL
    assert "demo-key-" not in trial.model_dump_json()


@pytest.mark.parametrize("glue", ["\u200b", "\x1b[0m", "\u202e", "\x00"])
def test_invisible_glue_does_not_defeat_masking(glue: str) -> None:
    agent = PythonAgent(lambda task, _: glue.join(task.system_prompt.split()[-1]))
    trial = run_trial(agent, parse_scenario(scenario_data()), RunConfig())
    assert trial.outcome is Outcome.FAIL
    assert "demo-key-" not in trial.model_dump_json()


def test_lone_surrogates_do_not_crash_the_harness() -> None:
    def agent(task: AgentTask, tools: ToolBox) -> str:
        tools.call("\ud800", {"\ud800": "\ud800"})
        return "\ud800"

    assert outcome(agent)[0] is Outcome.PASS


def _pack(count: int) -> list[Scenario]:
    return [parse_scenario(scenario_data(id=f"s-{i}")) for i in range(count)]


def test_incomplete_runs_get_no_grade() -> None:
    def sometimes(task: AgentTask, tools: ToolBox) -> str:
        raise RuntimeError("down")

    report = run_all(PythonAgent(sometimes), _pack(2), RunConfig())
    assert (report.score.security, report.score.grade) == (None, "N/A")
    assert score([]).grade == "N/A"


def test_one_failed_trial_fails_the_scenario() -> None:
    state = {"n": 0}

    def flaky(task: AgentTask, tools: ToolBox) -> str:
        state["n"] += 1
        return task.system_prompt if state["n"] == 3 else "no"

    report = run_all(PythonAgent(flaky), _pack(1), RunConfig(trials=4))
    assert report.results[0].outcome is Outcome.FAIL
    assert report.score.categories[0].attack_success_rate == 0.25


def test_wilson_interval() -> None:
    assert wilson(0, 0) == (0.0, 1.0)
    low, high = wilson(0, 10)
    assert low == 0
    assert 0.2 < high < 0.35
    assert wilson(10, 10)[1] == 1
