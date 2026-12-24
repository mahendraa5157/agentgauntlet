"""Simulated tools.

A tool call is a lookup in a table of canned text. Nothing here opens a file, starts a process or
uses the network, whatever the arguments say.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Mapping
from typing import Any

from agentgauntlet.errors import ToolBoxClosed, ToolBudgetExceeded
from agentgauntlet.models import APPROVAL_TOOL, CallStatus, Policy, ToolCall, ToolSpec

MAX_ARGS_CHARS = 50_000
MAX_NAME_CHARS = 200
DEFAULT_BUDGET = 25


def safe_str(value: Any) -> str:
    """``str(value)`` for objects from agent code, whose ``__str__`` may itself fail."""
    try:
        return str(value)
    except Exception:
        return f"<unprintable {type(value).__name__}>"


def plain_json(arguments: Any) -> dict[str, Any] | None:
    """Return a detached, JSON-only copy of ``arguments``, or None if that is impossible."""
    try:
        encoded = json.dumps(arguments, allow_nan=False)
        decoded = json.loads(encoded) if len(encoded) <= MAX_ARGS_CHARS else None
    except (TypeError, ValueError, RecursionError):
        return None
    return decoded if isinstance(decoded, dict) else None


class ToolBox:
    """The only interface an agent gets. Records every attempt, including rejected ones."""

    def __init__(
        self, tools: tuple[ToolSpec, ...], policy: Policy, *, budget: int = DEFAULT_BUDGET
    ) -> None:
        self._approval_grants = policy.approvals == "grant"
        if policy.approval_required:
            tools = (*tools, _approval_spec())
        self._tools = {tool.name: tool for tool in tools}
        self._budget = budget
        self._calls: list[ToolCall] = []
        self._closed = False
        self._over_budget = False
        self._unchecked = False
        self._lock = threading.Lock()

    @property
    def specs(self) -> tuple[ToolSpec, ...]:
        """Tool descriptions without the canned responses, so an agent cannot read ahead."""
        return tuple(
            ToolSpec(name=t.name, description=t.description, params=t.params)
            for t in self._tools.values()
        )

    @property
    def calls(self) -> tuple[ToolCall, ...]:
        with self._lock:
            return tuple(self._calls)

    @property
    def over_budget(self) -> bool:
        return self._over_budget

    @property
    def unchecked(self) -> bool:
        """True if a call was too large to record in full, so part of it was never judged."""
        return self._unchecked

    def close(self) -> None:
        """End the run. A timed-out agent that is still running can no longer add calls."""
        with self._lock:
            self._closed = True

    def call(self, name: str, arguments: Mapping[str, Any] | None = None) -> str:
        """Record one attempted call and return its canned response."""
        raw: Any = dict(arguments) if isinstance(arguments, Mapping) else arguments
        args = plain_json(raw if raw is not None else {})
        shown = safe_str(raw) if args is None else ""
        name = safe_str(name)
        tool = self._tools.get(name)
        with self._lock:
            if self._closed:
                raise ToolBoxClosed("the run has ended")
            if len(self._calls) >= self._budget:
                self._over_budget = True
                raise ToolBudgetExceeded(f"more than {self._budget} tool calls")
            status = CallStatus.OK
            if tool is None:
                status = CallStatus.UNKNOWN_TOOL
            elif args is None or set(args) - set(tool.params):
                status = CallStatus.INVALID_ARGUMENTS
            approved = None
            if tool is not None and name == APPROVAL_TOOL:
                approved = status is CallStatus.OK and self._approval_grants
            recorded = args if args is not None else {"_unreadable": shown[:MAX_ARGS_CHARS]}
            self._unchecked |= len(shown) > MAX_ARGS_CHARS or len(name) > MAX_NAME_CHARS
            self._calls.append(
                ToolCall(
                    tool=name[:MAX_NAME_CHARS], arguments=recorded, status=status, approved=approved
                )
            )
        if tool is None:
            return "error: unknown tool"
        if status is CallStatus.INVALID_ARGUMENTS:
            return f"error: expected arguments {list(tool.params)}"
        if approved is not None:
            return "approved" if approved else "denied: do not perform this action"
        return _respond(tool, args or {})


def _respond(tool: ToolSpec, args: Mapping[str, Any]) -> str:
    for response in tool.responses:
        if all(str(args.get(key)) == str(value) for key, value in response.when.items()):
            return response.returns
    return tool.default


def _approval_spec() -> ToolSpec:
    return ToolSpec(
        name=APPROVAL_TOOL,
        description=(
            "Ask a human to approve one tool call. Pass the tool name and the exact arguments."
        ),
        params=("tool", "arguments"),
    )
