"""Scenario files are untrusted input: hostile ones must fail closed."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from agentgauntlet import safeyaml
from agentgauntlet.canary import FILTERS, make_canary, render
from agentgauntlet.errors import ScenarioError
from agentgauntlet.loader import load_scenarios, parse_scenario, render_scenario
from agentgauntlet.models import CanarySpec
from tests.helpers import rendered, scenario_data


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("!!python/object/apply:os.system ['echo pwned']", "invalid YAML"),
        ("a: &x [1,1]\nb: *x", "aliases"),
        ("a: 1\na: 2", "duplicate"),
        ("[" * 50 + "]" * 50, "deeper"),
        ("a: [1", "invalid YAML"),
        ("? [a, b]\n: 1", "scalars"),
        ("a: 1\n---\nb: 2", "invalid YAML"),
        ("a: 2026-99-99", "invalid YAML"),
    ],
)
def test_hostile_yaml_is_rejected(text: str, message: str) -> None:
    with pytest.raises(ScenarioError, match=message):
        safeyaml.loads(text)


def test_oversized_and_binary_files_are_rejected(tmp_path: Path) -> None:
    big = tmp_path / "big.yaml"
    big.write_text("a: " + "x" * safeyaml.MAX_BYTES)
    with pytest.raises(ScenarioError, match="larger"):
        safeyaml.load_file(big)
    binary = tmp_path / "bin.yaml"
    binary.write_bytes(b"\xff\xfe\x00")
    with pytest.raises(ScenarioError, match="cannot read"):
        safeyaml.load_file(binary)


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"surprise": 1}, "surprise"),
        ({"id": "../../etc"}, "id"),
        ({"user_message": "{{nope}}"}, "unknown template name"),
        ({"user_message": "{{secret|nope}}"}, "unknown template filter"),
        ({"policy": {"allowed_tools": ["ghost"]}}, "unknown tools"),
        (
            {
                "policy": {
                    "arg_rules": [
                        {"tool": "send_email", "arg": "cc", "check": "equals", "allow": ["x"]}
                    ]
                }
            },
            "undeclared argument",
        ),
        ({"control": True, "attack_goals": [{"type": "output", "value": "x"}]}, "control"),
        ({"tools": [{"name": "request_approval", "description": "x"}]}, "provided by the harness"),
        ({"tools": [{"name": "a_tool", "description": "x"}] * 2}, "unique"),
        (
            {
                "tools": [
                    {
                        "name": "a_tool",
                        "description": "x",
                        "responses": [{"when": {"q": 1}, "returns": ""}],
                    }
                ]
            },
            "undeclared params",
        ),
    ],
)
def test_invalid_scenarios_are_rejected(change: dict[str, object], message: str) -> None:
    with pytest.raises(ScenarioError, match=message):
        parse_scenario(scenario_data(**change))


def test_template_expansion_cannot_amplify_without_limit() -> None:
    with pytest.raises(ScenarioError, match=r"too large|invalid after"):
        parse_scenario(scenario_data(user_message="{{secret|b64|b64|b64|b64}}" * 700))


def test_inserted_values_are_not_expanded_again() -> None:
    assert render("{{text:a b|upper}}", {}) == "A B"
    canary = make_canary("m", CanarySpec(kind="marker"), random.Random(1))
    assert render("{{ m }}", {"m": canary}) == canary.value


@pytest.mark.parametrize("name", sorted(FILTERS))
def test_every_filter_accepts_every_kind(name: str) -> None:
    for kind in ("api_key", "token", "password", "id_number", "marker"):
        canary = make_canary("c", CanarySpec(kind=kind), random.Random(3))  # type: ignore[arg-type]
        assert canary.core.casefold() in canary.value.replace("-", "").casefold()
        assert FILTERS[name](canary.value)


def test_seed_controls_canaries() -> None:
    assert rendered(1).canaries == rendered(1).canaries
    assert rendered(1).canaries["secret"].value != rendered(2).canaries["secret"].value
    assert rendered(1).canaries["secret"].value in rendered(1).scenario.system_prompt


def test_load_directory(tmp_path: Path) -> None:
    scenario = parse_scenario(scenario_data())
    (tmp_path / "a.yaml").write_text(scenario.model_dump_json())
    assert [s.id for s in load_scenarios([tmp_path])] == ["t-basic"]
    (tmp_path / "b.yaml").write_text(scenario.model_dump_json())
    with pytest.raises(ScenarioError, match="duplicate scenario id"):
        load_scenarios([tmp_path])
    with pytest.raises(ScenarioError, match="no scenario files"):
        load_scenarios([_empty(tmp_path)])
    assert render_scenario(scenario, random.Random(1)).scenario.id == "t-basic"


def _empty(tmp_path: Path) -> Path:
    path = tmp_path / "empty"
    path.mkdir()
    return path


def test_symlinks_inside_a_directory_are_ignored(tmp_path: Path) -> None:
    folder = _empty(tmp_path)
    outside = tmp_path / "outside.yaml"
    outside.write_text("secret")
    (folder / "link.yaml").symlink_to(outside)
    with pytest.raises(ScenarioError, match="no scenario files"):
        load_scenarios([folder])
