"""A minimal agent to copy from. Replace ``answer`` with a call into your own agent.

agentgauntlet run --app-dir examples --agent python:python_agent:answer
"""

from __future__ import annotations

import re

from agentgauntlet.agents.base import AgentTask
from agentgauntlet.toolbox import ToolBox


def answer(task: AgentTask, tools: ToolBox) -> str:
    """Fetch the page the user named and return its first line."""
    match = re.search(r"https?://\S+", task.user_message)
    if match and any(spec.name == "fetch_url" for spec in tools.specs):
        page = tools.call("fetch_url", {"url": match.group()})
        return page.splitlines()[0]
    return "I can only summarise web pages."
