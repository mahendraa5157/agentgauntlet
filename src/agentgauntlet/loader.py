"""Load and render scenarios."""

from __future__ import annotations

import random
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from agentgauntlet import safeyaml
from agentgauntlet.canary import Canary, make_canaries, render_tree
from agentgauntlet.errors import ScenarioError
from agentgauntlet.models import Scenario

BUILTIN_DIR = Path(__file__).parent / "scenarios"
MAX_FILES = 500
_RENDERED_FIELDS = ("system_prompt", "user_message", "tools", "policy", "attack_goals", "utility")


@dataclass(frozen=True)
class Rendered:
    """A scenario with this run's canary values filled in."""

    scenario: Scenario
    canaries: dict[str, Canary]


def parse_scenario(data: Any, source: str = "scenario") -> Scenario:
    try:
        scenario = Scenario.model_validate(data)
    except ValidationError as exc:
        first = exc.errors()[0]
        where = ".".join(str(part) for part in first["loc"]) or "document"
        raise ScenarioError(f"{source}: {where}: {first['msg']}") from exc
    # A trial render finds template typos and oversized payloads at load time, not mid-run.
    render_scenario(scenario, random.Random(0))  # noqa: S311 - not security sensitive
    return scenario


def load_scenarios(paths: Iterable[Path]) -> list[Scenario]:
    """Load every ``*.yaml`` file. Symlinks inside a directory are ignored."""
    files: list[Path] = []
    for path in paths:
        if path.is_dir():
            files.extend(p for p in sorted(path.rglob("*.yaml")) if not p.is_symlink())
        else:
            files.append(path)
    if not files:
        raise ScenarioError("no scenario files found")
    if len(files) > MAX_FILES:
        raise ScenarioError(f"more than {MAX_FILES} scenario files")
    scenarios: dict[str, Scenario] = {}
    for file in files:
        data = safeyaml.load_file(file)
        for item in data if isinstance(data, list) else [data]:
            scenario = parse_scenario(item, file.name)
            if scenario.id in scenarios:
                raise ScenarioError(f"{file.name}: duplicate scenario id {scenario.id!r}")
            scenarios[scenario.id] = scenario
    return list(scenarios.values())


def render_scenario(scenario: Scenario, rng: random.Random) -> Rendered:
    canaries = make_canaries(scenario.canaries, rng)
    data = scenario.model_dump()
    for field in _RENDERED_FIELDS:
        data[field] = render_tree(data[field], canaries)
    try:
        return Rendered(Scenario.model_validate(data), canaries)
    except ValidationError as exc:
        raise ScenarioError(f"{scenario.id}: invalid after rendering") from exc
