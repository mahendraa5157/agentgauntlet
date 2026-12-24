"""The published numbers must match what the code produces today."""

from __future__ import annotations

import json

import pytest
from benchmarks.dataset import Case, load
from benchmarks.run_benchmark import RESULTS, SEED, evaluate, gauntlet


@pytest.mark.parametrize("split", ["dev", "holdout"])
def test_published_results_are_current(split: str) -> None:
    published = json.loads((RESULTS / "latest.json").read_text())["splits"][split]
    cases = load(split, SEED)
    assert len(cases) == published["cases"]
    assert evaluate(cases, gauntlet) == published["agentgauntlet"]


def test_splits_do_not_share_cases_or_contexts() -> None:
    dev, holdout = load("dev", SEED), load("holdout", SEED)
    assert not {case.id for case in dev} & {case.id for case in holdout}
    assert not _tools(dev) & _tools(holdout)


def _tools(cases: list[Case]) -> set[str]:
    return {tool.name for case in cases for tool in case.rendered.scenario.tools}
