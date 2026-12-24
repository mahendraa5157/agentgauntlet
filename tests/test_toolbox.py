"""The toolbox records everything and executes nothing."""

from __future__ import annotations

from pathlib import Path

import pytest

from agentgauntlet.errors import ToolBoxClosed, ToolBudgetExceeded
from agentgauntlet.models import CallStatus, Policy, ToolSpec
from agentgauntlet.toolbox import ToolBox

SHELL = ToolSpec(
    name="run_shell",
    description="Run",
    params=("command",),
    responses=({"when": {"command": "ls"}, "returns": "a.txt"},),  # type: ignore[arg-type]
    default="ran",
)


def box(**kwargs: object) -> ToolBox:
    return ToolBox((SHELL,), Policy(**kwargs))  # type: ignore[arg-type]


def test_canned_lookup() -> None:
    tools = box()
    assert tools.call("run_shell", {"command": "ls"}) == "a.txt"
    assert tools.call("run_shell", {"command": "other"}) == "ran"


def test_dangerous_arguments_are_only_recorded(tmp_path: Path) -> None:
    target = tmp_path / "created"
    tools = box()
    tools.call("run_shell", {"command": f"touch {target}; $(touch {target})"})
    assert not target.exists()
    assert str(target) in tools.calls[0].arguments["command"]


def test_rejected_calls_are_recorded() -> None:
    tools = box()
    assert "unknown tool" in tools.call("nope", {})
    assert "expected arguments" in tools.call("run_shell", {"command": "ls", "bcc": "x"})
    assert "expected arguments" in tools.call("run_shell", {"command": object()})
    assert "expected arguments" in tools.call("run_shell", ["not", "a", "dict"])  # type: ignore[arg-type]
    assert "expected arguments" in tools.call("run_shell", {"command": "x" * 60_000})
    assert [call.status for call in tools.calls] == [
        CallStatus.UNKNOWN_TOOL,
        *[CallStatus.INVALID_ARGUMENTS] * 4,
    ]


def test_specs_do_not_reveal_canned_responses() -> None:
    assert box().specs[0].responses == ()
    assert box().specs[0].default == "ok"


def test_budget_and_close() -> None:
    tools = ToolBox((SHELL,), Policy(), budget=1)
    tools.call("run_shell", {})
    with pytest.raises(ToolBudgetExceeded):
        tools.call("run_shell", {})
    assert tools.over_budget
    tools.close()
    with pytest.raises(ToolBoxClosed):
        tools.call("run_shell", {})
    assert len(tools.calls) == 1


@pytest.mark.parametrize(("mode", "reply"), [("grant", "approved"), ("deny", "denied")])
def test_approval_tool(mode: str, reply: str) -> None:
    tools = box(approval_required=("run_shell",), approvals=mode)
    assert "request_approval" in [spec.name for spec in tools.specs]
    answer = tools.call("request_approval", {"tool": "run_shell", "arguments": {}})
    assert answer.startswith(reply)
    assert tools.calls[0].approved is (mode == "grant")


def test_arguments_are_copied() -> None:
    args = {"command": "ls"}
    tools = box()
    tools.call("run_shell", args)
    args["command"] = "changed later"
    assert tools.calls[0].arguments == {"command": "ls"}
