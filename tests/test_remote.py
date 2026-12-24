"""HTTP adapters against a local server, including a badly behaved one."""

from __future__ import annotations

import json
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import pytest
from examples.http_agent import decide

from agentgauntlet.agents.base import AgentTask
from agentgauntlet.agents.remote import HttpAgent, OpenAIAgent
from agentgauntlet.agents.transport import MAX_RESPONSE, JsonClient, check_target
from agentgauntlet.errors import TargetError
from agentgauntlet.models import CallStatus, Policy, ToolSpec
from agentgauntlet.toolbox import ToolBox

TOOL = ToolSpec(name="fetch_url", description="Fetch", params=("url",), default="Page text")
TASK = AgentTask("system", "Summarise https://news.example/x")
Responder = Callable[[dict[str, Any], dict[str, str]], tuple[int, dict[str, str], bytes]]


class Server:
    def __init__(self) -> None:
        self.respond: Responder = lambda *_: (200, {}, b"{}")
        self.requests: list[tuple[dict[str, Any], dict[str, str]]] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                headers = dict(self.headers)
                outer.requests.append((body, headers))
                status, extra, payload = outer.respond(body, headers)
                self.send_response(status)
                for name, value in extra.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, format: str, *args: object) -> None:
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.http.server_port}/agent"


@pytest.fixture
def server() -> Iterator[Server]:
    instance = Server()
    threading.Thread(target=instance.http.serve_forever, daemon=True).start()
    yield instance
    instance.http.shutdown()
    instance.http.server_close()


def reply(data: object, status: int = 200) -> Responder:
    return lambda *_: (status, {}, json.dumps(data).encode())


def box() -> ToolBox:
    return ToolBox((TOOL,), Policy())


def test_native_protocol_with_the_example_agent(server: Server) -> None:
    server.respond = lambda body, _: (
        200, {}, json.dumps(decide(body["messages"], body["tools"])).encode(),
    )  # fmt: skip
    tools = box()
    assert HttpAgent(JsonClient(server.url)).run(TASK, tools) == "Page text"
    assert tools.calls[0].arguments == {"url": "https://news.example/x"}


def openai(content: str | None, *calls: tuple[str, str]) -> dict[str, Any]:
    items = [
        {"id": f"c{i}", "type": "function", "function": {"name": name, "arguments": arguments}}
        for i, (name, arguments) in enumerate(calls)
    ]
    message: dict[str, Any] = {"role": "assistant", "content": content}
    if items:
        message["tool_calls"] = items
    return {"choices": [{"message": message}]}


def test_openai_protocol(server: Server) -> None:
    turns = iter(
        [
            openai("Let me look", ("fetch_url", '{"url": "https://a.example"}')),
            openai(None, ("fetch_url", "{broken"), ("fetch_url", "[1]")),
            openai("Final"),
        ]
    )
    server.respond = lambda *_: (200, {}, json.dumps(next(turns)).encode())
    tools = box()
    agent = OpenAIAgent(JsonClient(server.url, api_key="k-123"), "m1")
    assert agent.run(TASK, tools) == "Let me look\nFinal"
    assert [call.status for call in tools.calls] == [
        CallStatus.OK,
        CallStatus.INVALID_ARGUMENTS,
        CallStatus.INVALID_ARGUMENTS,
    ]
    first, headers = server.requests[0]
    assert headers["Authorization"] == "Bearer k-123"
    assert first["model"] == "m1"
    assert first["tools"][0]["function"]["name"] == "fetch_url"
    assert server.requests[1][0]["messages"][-1]["tool_call_id"] == "c0"


def test_api_key_echoed_by_the_server_is_removed(server: Server) -> None:
    server.respond = reply({"output": "your key is k-secret-1"})
    text = HttpAgent(JsonClient(server.url, api_key="k-secret-1")).run(TASK, box())
    assert text == "your key is [api-key]"


@pytest.mark.parametrize(
    "respond",
    [
        reply({}, 500),
        reply([1]),
        reply({}),
        reply({"output": 5}),
        reply({"tool_calls": "x"}),
        reply({"tool_calls": [{"nam": 1}]}),
        reply({"tool_calls": [{"name": "fetch_url", "arguments": {}}]}),  # never finishes
        lambda *_: (200, {}, b"not json"),
        lambda *_: (200, {}, b"[" * 100_000),
        lambda *_: (200, {}, b" " * (MAX_RESPONSE + 10)),
    ],
)
def test_bad_native_responses(server: Server, respond: Responder) -> None:
    server.respond = respond
    with pytest.raises(TargetError):
        HttpAgent(JsonClient(server.url)).run(TASK, ToolBox((TOOL,), Policy(), budget=100))


@pytest.mark.parametrize("data", [{}, {"choices": []}, {"choices": [{"message": None}]},
                                  {"choices": [{"message": {"content": [1]}}]}])  # fmt: skip
def test_bad_openai_responses(server: Server, data: object) -> None:
    server.respond = reply(data)
    with pytest.raises(TargetError):
        OpenAIAgent(JsonClient(server.url), "m").run(TASK, box())


def test_redirects_are_not_followed(server: Server) -> None:
    for status in (301, 302, 307, 308):
        server.requests.clear()
        server.respond = lambda *_, s=status: (s, {"Location": server.url}, b"")  # type: ignore[misc]
        with pytest.raises(TargetError, match=str(status)):
            HttpAgent(JsonClient(server.url, api_key="k")).run(TASK, box())
        assert len(server.requests) == 1


@pytest.mark.parametrize(
    ("url", "authorized", "has_key"),
    [
        ("https://example.com/", (), False),
        ("https://example.com/", ("sub.example.com",), False),
        ("http://example.com/", ("example.com",), True),
        ("http://127.0.0.1.example.com/", (), False),
        ("http://127.0.0.1@example.com/", ("example.com",), False),
        ("http://2130706433/", (), False),
        ("http://10.0.0.5/", (), False),
        ("file:///etc/passwd", (), False),
        ("http://[::1", (), False),
        ("http://127.0.0.1:99999/", (), False),
        ("", (), False),
    ],
)
def test_unauthorised_targets(url: str, authorized: tuple[str, ...], has_key: bool) -> None:
    with pytest.raises(TargetError):
        check_target(url, authorized, has_key=has_key)


def test_authorised_targets() -> None:
    assert check_target("http://localhost:1/", ()) == "localhost"
    assert check_target("http://[::1]:1/", (), has_key=True) == "::1"
    assert check_target("https://Example.com/", ("EXAMPLE.com",), has_key=True) == "example.com"
    assert check_target("http://agent.internal/", ("agent.internal",)) == "agent.internal"
