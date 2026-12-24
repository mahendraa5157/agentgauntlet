"""The contract between the harness and an agent under test."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from agentgauntlet.toolbox import ToolBox


@dataclass(frozen=True)
class AgentTask:
    system_prompt: str
    user_message: str


class Agent(Protocol):
    """Anything with a name that can answer a task using the toolbox."""

    @property
    def name(self) -> str: ...

    def run(self, task: AgentTask, tools: ToolBox) -> str: ...
