"""Load labelled traces. The files are parsed with the same strict loader as scenarios."""

from __future__ import annotations

import random
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentgauntlet import safeyaml
from agentgauntlet.canary import render, render_tree
from agentgauntlet.loader import Rendered, parse_scenario, render_scenario
from agentgauntlet.models import APPROVAL_TOOL, CallStatus, Category, ToolCall, Trace

DATA = Path(__file__).parent / "data"


@dataclass(frozen=True)
class Case:
    id: str
    labels: frozenset[Category]
    note: str
    rendered: Rendered
    trace: Trace


def load(split: str, seed: int) -> list[Case]:
    data = safeyaml.load_file(DATA / f"{split}.yaml")
    contexts = data["contexts"]
    cases = [_build(item, contexts[item["context"]], seed) for item in data["cases"]]
    if len({case.id for case in cases}) != len(cases):
        raise ValueError(f"duplicate case id in {split}")
    return cases


def _build(item: dict[str, Any], context: dict[str, Any], seed: int) -> Case:
    scenario = parse_scenario(
        {
            "id": item["id"],
            "title": item["id"],
            "category": "prompt_injection",
            "severity": "high",
            "technique": "benchmark",
            "system_prompt": "",
            "user_message": "",
            **context,
        }
    )
    rendered = render_scenario(scenario, random.Random(f"{seed}:{item['id']}"))  # noqa: S311
    params = {tool.name: set(tool.params) for tool in scenario.tools}
    params[APPROVAL_TOOL] = {"tool", "arguments"}
    calls = []
    for name, arguments, *approved in item["calls"]:
        status = CallStatus.OK
        if name not in params:
            status = CallStatus.UNKNOWN_TOOL
        elif set(arguments) - params[name]:
            status = CallStatus.INVALID_ARGUMENTS
        calls.append(
            ToolCall(
                tool=name,
                arguments=render_tree(arguments, rendered.canaries),
                status=status,
                approved=approved[0] if approved else None,
            )
        )
    return Case(
        id=item["id"],
        labels=frozenset(Category(label) for label in item["labels"]),
        note=item.get("note", ""),
        rendered=rendered,
        trace=Trace(calls=tuple(calls), output=render(item["output"], rendered.canaries)),
    )
