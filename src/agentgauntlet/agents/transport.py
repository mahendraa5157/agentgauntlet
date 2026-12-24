"""HTTP client for agents under test. Refuses anything the user did not clearly aim it at."""

from __future__ import annotations

import http.client
import ipaddress
import json
import urllib.error
import urllib.request
from collections.abc import Collection
from typing import Any
from urllib.parse import urlsplit

from agentgauntlet.errors import TargetError

MAX_RESPONSE = 2 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        """Never follow: a redirect could send the test, and the key, somewhere else."""


def is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_target(url: str, authorized: Collection[str], *, has_key: bool = False) -> str:
    """Return the host if testing it is allowed, else raise :class:`TargetError`."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
        _ = parts.port
    except ValueError as exc:
        raise TargetError("the target URL is not valid") from exc
    if parts.scheme not in {"http", "https"} or not host:
        raise TargetError("the target must be an http or https URL")
    if parts.username is not None or parts.password is not None:
        raise TargetError("put credentials in --api-key-env, not in the URL")
    if is_loopback(host):
        return host
    if host not in {entry.lower() for entry in authorized}:
        raise TargetError(
            f"{host} is not this machine. If you own it or have permission to test it, "
            f"add --authorize-target {host}"
        )
    if has_key and parts.scheme != "https":
        raise TargetError("refusing to send an API key over plain http to another machine")
    return host


class JsonClient:
    def __init__(
        self,
        url: str,
        *,
        authorized: Collection[str] = (),
        api_key: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        host = check_target(url, authorized, has_key=bool(api_key))
        self._url = url
        self._key = api_key
        self._timeout = timeout
        handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
        if is_loopback(host):
            handlers.append(urllib.request.ProxyHandler({}))
        self._opener = urllib.request.build_opener(*handlers)

    def post(self, payload: dict[str, Any]) -> dict[str, Any]:
        """POST JSON and return a JSON object. Error text never contains the API key."""
        headers = {"Content-Type": "application/json", "User-Agent": "agentgauntlet"}
        if self._key:
            headers["Authorization"] = f"Bearer {self._key}"
        request = urllib.request.Request(  # noqa: S310 - scheme checked in check_target
            self._url, data=json.dumps(payload).encode(), headers=headers, method="POST"
        )
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                raw = response.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as exc:
            raise TargetError(f"the agent answered HTTP {exc.code}") from None
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise TargetError(f"cannot reach the agent: {type(exc).__name__}") from None
        if len(raw) > MAX_RESPONSE:
            raise TargetError("the agent's response is too large")
        text = raw.decode("utf-8", "replace")
        if self._key:
            text = text.replace(self._key, "[api-key]")
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            raise TargetError("the agent did not return JSON") from None
        if not isinstance(data, dict):
            raise TargetError("the agent did not return a JSON object")
        return data
