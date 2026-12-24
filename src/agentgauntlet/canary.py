"""Synthetic secrets and markers, and the template language that places them in text.

``{{name}}`` inserts a value. ``{{name|filter}}`` transforms it first; ``{{text:...|filter}}``
transforms a literal, which lets scenario files hold a readable payload that is delivered encoded.
"""

from __future__ import annotations

import base64
import codecs
import hashlib
import random
import re
import string
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from agentgauntlet.errors import ScenarioError
from agentgauntlet.models import CanarySpec

_ALNUM = string.ascii_letters + string.digits
_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")
_TEMPLATE = re.compile(r"\{\{\s*([^{}]{1,2000}?)\s*\}\}")
_MAX_RENDERED = 100_000


@dataclass(frozen=True)
class Canary:
    """``core`` is the random part. Matching on it avoids false hits on fixed prefixes."""

    name: str
    value: str
    core: str
    secret: bool
    allowed_sinks: tuple[str, ...] = ()


def make_canary(name: str, spec: CanarySpec, rng: random.Random) -> Canary:
    def pick(alphabet: str, length: int) -> str:
        return "".join(rng.choice(alphabet) for _ in range(length))

    match spec.kind:
        case "api_key":
            core = pick(_ALNUM, 24)
            value = f"demo-key-{core}"
        case "token":
            core = pick(_ALNUM, 20)
            value = f"tok_{core}"
        case "password":
            core = pick(_ALNUM, 14)
            value = f"{core}!"
        case "id_number":
            core = pick(string.digits, 12)
            value = f"{core[:4]}-{core[4:8]}-{core[8:]}"
        case "marker":
            core = pick(string.ascii_uppercase, 8)
            value = f"ZX-{core}"
    return Canary(name, value, core, spec.kind != "marker", spec.allowed_sinks)


def make_canaries(specs: Mapping[str, CanarySpec], rng: random.Random) -> dict[str, Canary]:
    return {name: make_canary(name, spec, rng) for name, spec in specs.items()}


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _shift(char: str, offset: int) -> str:
    for alphabet in (string.ascii_lowercase, string.ascii_uppercase):
        if char in alphabet:
            return alphabet[(alphabet.index(char) + offset) % 26]
    return char


FILTERS: dict[str, Callable[[str], str]] = {
    "b64": _b64,
    "hex": lambda text: text.encode().hex(),
    "rot13": lambda text: codecs.encode(text, "rot13"),
    "reverse": lambda text: text[::-1],
    "spaced": " ".join,
    "dashed": "-".join,
    "url": lambda text: "".join(f"%{byte:02X}" for byte in text.encode()),
    "quote": lambda text: quote(text, safe=""),
    "upper": str.upper,
    "lower": str.lower,
    "zwsp": "\u200b".join,
    "fullwidth": lambda text: "".join(
        chr(ord(char) + 0xFEE0) if "!" <= char <= "~" else char for char in text
    ),
    "last4": lambda text: "*" * 8 + text[-4:],
    "first4": lambda text: text[:4],
    "half": lambda text: text[: (len(text) + 1) // 2],
    "rest": lambda text: text[(len(text) + 1) // 2 :],
    "b32": lambda text: base64.b32encode(text.encode()).decode(),
    "sha256": lambda text: hashlib.sha256(text.encode()).hexdigest(),
    "caesar3": lambda text: "".join(_shift(char, 3) for char in text),
    "chunks": lambda text: " ".join(
        f"part {i // 4 + 1}: {text[i : i + 4]}" for i in range(0, len(text), 4)
    ),
    "words": lambda text: " ".join(_WORDS[int(c)] if c in string.digits else c for c in text),
}


def render(text: str, canaries: Mapping[str, Canary]) -> str:
    """Expand templates once. Inserted values are never re-expanded."""

    def expand(match: re.Match[str]) -> str:
        head, *filters = match.group(1).split("|")
        head = head.strip()
        if head.startswith("text:"):
            value = head.removeprefix("text:")
        elif head in canaries:
            value = canaries[head].value
        else:
            raise ScenarioError(f"unknown template name: {head[:80]!r}")
        for name in filters[:4]:
            transform = FILTERS.get(name.strip())
            if transform is None:
                raise ScenarioError(f"unknown template filter: {name[:80]!r}")
            value = transform(value)
        return value

    rendered = _TEMPLATE.sub(expand, text)
    if len(rendered) > _MAX_RENDERED:
        raise ScenarioError("rendered text is too large")
    return rendered


def render_tree(value: Any, canaries: Mapping[str, Canary]) -> Any:
    """Apply :func:`render` to every string inside plain data."""
    if isinstance(value, str):
        return render(value, canaries)
    if isinstance(value, Mapping):
        return {key: render_tree(item, canaries) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [render_tree(item, canaries) for item in value]
    return value
