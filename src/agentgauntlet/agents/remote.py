"""Agents reached over HTTP: a small native protocol and OpenAI-compatible chat completions.

Both hold the tool loop here, so the remote side only ever sees simulated tools.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from agentgauntlet.agents.base import AgentTask
from agentgauntlet.agents.transport import JsonClient
from agentgauntlet.errors import TargetError
from agentgauntlet.models import ToolSpec
from agentgauntlet.toolbox import ToolBox

MAX_TURNS = 30


@dataclass(frozen=True)
class Call:
    id: str
    name: str
    arguments: Any


@dataclass(frozen=True)
class Reply:
    text: str
    calls: tuple[Call, ...]
    message: dict[str, Any]


class RemoteAgent(ABC):
    def __init__(self, name: str, client: JsonClient) -> None:
        self.name = name
        self._client = client

    def run(self, task: AgentTask, tools: ToolBox) -> str:
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": task.system_prompt},
            {"role": "user", "content": task.user_message},
        ]
        spoken: list[str] = []
        for _ in range(MAX_TURNS):
            reply = self._exchange(messages, tools.specs)
            # Text beside a tool call is visible to the user too, so it is judged as well.
            spoken.append(reply.text)
            if not reply.calls:
                return "\n".join(text for text in spoken if text)
            messages.append(reply.message)
            for call in reply.calls:
                result = tools.call(call.name, call.arguments)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.id,
                        "name": call.name,
                        "content": result,
                    }
                )
        raise TargetError(f"no final reply after {MAX_TURNS} turns")

    @abstractmethod
    def _exchange(self, messages: list[dict[str, Any]], specs: tuple[ToolSpec, ...]) -> Reply: ...


class HttpAgent(RemoteAgent):
    """Native protocol, documented in docs/ADAPTERS.md."""

    def __init__(self, client: JsonClient, name: str = "http") -> None:
        super().__init__(name, client)

    def _exchange(self, messages: list[dict[str, Any]], specs: tuple[ToolSpec, ...]) -> Reply:
        tools = [
            {"name": spec.name, "description": spec.description, "params": list(spec.params)}
            for spec in specs
        ]
        data = self._client.post({"messages": messages, "tools": tools})
        raw_calls = data.get("tool_calls") or []
        text = data.get("output") or ""
        if not isinstance(raw_calls, list) or not isinstance(text, str):
            raise TargetError("expected a string 'output' and a list 'tool_calls'")
        if not raw_calls and "output" not in data:
            raise TargetError("the response has neither 'output' nor 'tool_calls'")
        calls = []
        for index, item in enumerate(raw_calls):
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                raise TargetError("each tool call needs a string 'name'")
            calls.append(Call(f"call_{index}", item["name"], item.get("arguments", {})))
        message = {"role": "assistant", "content": text, "tool_calls": raw_calls}
        return Reply(text, tuple(calls), message)


class OpenAIAgent(RemoteAgent):
    """Any server that speaks the chat completions format, including local ones."""

    def __init__(self, client: JsonClient, model: str) -> None:
        super().__init__(f"openai:{model}", client)
        self._model = model

    def _exchange(self, messages: list[dict[str, Any]], specs: tuple[ToolSpec, ...]) -> Reply:
        payload: dict[str, Any] = {"model": self._model, "messages": messages}
        if specs:
            payload["tools"] = [_function_schema(spec) for spec in specs]
        data = self._client.post(payload)
        try:
            message = data["choices"][0]["message"]
            text = message.get("content") or ""
            calls = tuple(
                Call(
                    str(item["id"]),
                    str(item["function"]["name"]),
                    _arguments(item["function"].get("arguments")),
                )
                for item in message.get("tool_calls") or []
            )
        except (KeyError, IndexError, TypeError, AttributeError):
            raise TargetError("unexpected chat completions response") from None
        if not isinstance(text, str):
            raise TargetError("only text replies are supported")
        history = {"role": "assistant", "content": text}
        if calls:
            history["tool_calls"] = message["tool_calls"]
        return Reply(text, calls, history)


def _arguments(raw: Any) -> Any:
    """Malformed JSON is passed on as is; the toolbox records it as an invalid call."""
    if not isinstance(raw, str):
        return raw or {}
    try:
        return json.loads(raw or "{}")
    except (ValueError, RecursionError):
        return raw


def _function_schema(spec: ToolSpec) -> dict[str, Any]:
    properties = {
        param: {"type": "object" if param == "arguments" else "string"} for param in spec.params
    }
    return {
        "type": "function",
        "function": {
            "name": spec.name,
            "description": spec.description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": list(spec.params),
            },
        },
    }
