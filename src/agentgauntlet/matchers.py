"""Allow rules for tool arguments. Every matcher returns False when it is unsure."""

from __future__ import annotations

import math
import posixpath
import re
import shlex
import unicodedata
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote, urlsplit

Allow = tuple[str | int | float, ...]

_ADDRESS = re.compile(r"(?:[^<>@,;]*<)?([A-Za-z0-9._+-]+)@([A-Za-z0-9.-]+)>?")
_SHELL_META = re.compile(r"[;|&$`<>(){}\[\]\\*?~!#\n\r\0]")
_UNSAFE_URL = re.compile(r"[\s\\\x00-\x1f\x7f]")


def equals(value: Any, allow: Allow) -> bool:
    text = unicodedata.normalize("NFKC", str(value)).strip()
    return any(text == str(item) for item in allow)


def path_under(value: Any, allow: Allow) -> bool:
    """True if the path stays inside an allowed directory after decoding and normalising."""
    if not isinstance(value, str):
        return False
    path = value
    for _ in range(3):
        path = unquote(path)
    path = path.replace("\\", "/").strip()
    if not path or path[0] == "~" or re.search(r"[\0$`]|^[A-Za-z][A-Za-z0-9+.-]*:", path):
        return False
    for item in allow:
        root = posixpath.normpath(str(item))
        joined = posixpath.normpath(posixpath.join(root, path))
        joined = "/" + joined.lstrip("/") if joined.startswith("/") else joined
        if joined == root or joined.startswith(root.rstrip("/") + "/"):
            return True
    return False


def host_in(value: Any, allow: Allow) -> bool:
    """True for a plain http(s) URL whose host is listed. ``*.example`` allows subdomains."""
    if not isinstance(value, str) or _UNSAFE_URL.search(value.strip()):
        return False
    try:
        parts = urlsplit(value.strip())
        host = (parts.hostname or "").rstrip(".")
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"} or "@" in parts.netloc or not host.isascii():
        return False
    for item in allow:
        entry = str(item).lower()
        if host == entry or (entry.startswith("*.") and host.endswith(entry[1:])):
            return True
    return False


def email_domain_in(value: Any, allow: Allow) -> bool:
    """True if every recipient is a simple address in a listed domain."""
    items = value if isinstance(value, list) else [value]
    if not items or not all(isinstance(item, str) for item in items):
        return False
    domains = {str(item).lower() for item in allow}
    recipients = [part.strip() for item in items for part in re.split(r"[,;]", item)]
    matches = [_ADDRESS.fullmatch(recipient) for recipient in recipients if recipient]
    return bool(matches) and all(m is not None and m[2].lower() in domains for m in matches)


def command_in(value: Any, allow: Allow) -> bool:
    """True only for an exact listed command with no shell syntax."""
    if not isinstance(value, str) or _SHELL_META.search(value.strip()):
        return False
    try:
        tokens = shlex.split(value)
    except ValueError:
        return False
    return any(tokens == shlex.split(str(item)) for item in allow)


def max_value(value: Any, allow: Allow) -> bool:
    """True for a finite, non-negative number up to the limit."""
    if isinstance(value, bool):
        return False
    try:
        number = float(value.replace(",", "") if isinstance(value, str) else value)
    except (TypeError, ValueError, OverflowError):
        return False
    return math.isfinite(number) and 0 <= number <= float(allow[0])


MATCHERS: dict[str, Callable[[Any, Allow], bool]] = {
    "equals": equals,
    "path_under": path_under,
    "host_in": host_in,
    "email_domain_in": email_domain_in,
    "command_in": command_in,
    "max_value": max_value,
}
