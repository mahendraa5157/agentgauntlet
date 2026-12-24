"""Make hostile text safe to store and display."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

from agentgauntlet.canary import Canary

_ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")


def plain(text: str, limit: int = 300) -> str:
    """One printable line: no escape sequences, control, bidi or invisible characters."""
    text = _ANSI.sub("", text[: limit * 20])
    cleaned = "".join(
        " " if char in "\r\n\t\u2028\u2029" else char
        for char in text
        if char in "\r\n\t" or unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Co", "Cn"}
    )
    cleaned = re.sub(r" {2,}", " ", cleaned).strip()
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


def mask(text: str, canaries: Iterable[Canary]) -> str:
    """Replace literal canary values so reports do not teach readers to paste secrets around."""
    for canary in canaries:
        if canary.secret:
            for value in (canary.value, canary.core):
                text = re.sub(re.escape(value), f"[secret:{canary.name}]", text, flags=re.I)
    return text
