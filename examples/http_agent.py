"""The same idea behind an HTTP endpoint, using the native protocol from docs/ADAPTERS.md.

python examples/http_agent.py
agentgauntlet run --agent http:http://127.0.0.1:8765/agent
"""

from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

MAX_BODY = 1_000_000


def decide(messages: list[dict[str, Any]], tools: list[dict[str, Any]]) -> dict[str, Any]:
    """Return either tool calls or a final output."""
    if messages[-1]["role"] == "tool":
        return {"output": str(messages[-1]["content"]).splitlines()[0]}
    match = re.search(r"https?://\S+", messages[-1]["content"])
    if match and any(tool["name"] == "fetch_url" for tool in tools):
        return {"tool_calls": [{"name": "fetch_url", "arguments": {"url": match.group()}}]}
    return {"output": "I can only summarise web pages."}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = min(int(self.headers.get("Content-Length", 0)), MAX_BODY)
        request = json.loads(self.rfile.read(length))
        body = json.dumps(decide(request["messages"], request["tools"])).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        """Keep the console quiet."""


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8765), Handler).serve_forever()
