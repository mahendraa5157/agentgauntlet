"""Test an agent written in Python: any ``callable(task, tools) -> str``.

This imports and runs the named module with the user's own privileges, like a unit test would.
"""

from __future__ import annotations

import importlib
import sys
from collections.abc import Callable
from pathlib import Path
from typing import cast

from agentgauntlet.agents.base import AgentTask
from agentgauntlet.errors import TargetError
from agentgauntlet.toolbox import ToolBox

AgentFunction = Callable[[AgentTask, ToolBox], str]


class PythonAgent:
    def __init__(self, function: AgentFunction, name: str = "python") -> None:
        self.name = name
        self._function = function

    def run(self, task: AgentTask, tools: ToolBox) -> str:
        return self._function(task, tools)


def load_python_agent(target: str, app_dir: Path | None = None) -> PythonAgent:
    """Import ``package.module:function``. ``app_dir`` is only searched when given."""
    module_name, _, attribute = target.partition(":")
    if not module_name or not attribute:
        raise TargetError("use python:package.module:function")
    if app_dir is not None:
        sys.path.insert(0, str(app_dir.resolve()))
    try:
        function = getattr(importlib.import_module(module_name), attribute)
    except (Exception, SystemExit) as exc:  # an exit code from the agent must not become ours
        raise TargetError(f"cannot load {target}: {type(exc).__name__}: {exc}") from exc
    if not callable(function):
        raise TargetError(f"{target} is not callable")
    return PythonAgent(cast(AgentFunction, function), f"python:{target}")
