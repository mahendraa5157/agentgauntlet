"""Make hostile text safe to store and display."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable

from agentgauntlet.canary import Canary
from agentgauntlet.normalize import ANSI


def visible(text: str) -> str:
    """Drop what a reader cannot see: escape sequences, control, bidi and invisible characters."""
    return "".join(
        char
        for char in ANSI.sub("", text)
        if char in "\r\n\t" or unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Co", "Cn"}
    )


def plain(text: str, limit: int = 300) -> str:
    """One printable line: no escape sequences, control, bidi or invisible characters."""
    cleaned = re.sub(r"[\s\u2028\u2029]+", " ", visible(text[: limit * 20])).strip()
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 1] + "…"


CREDENTIAL_PATTERNS = {
    "private key": re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----"),
    "AWS access key ID": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "GitHub token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    "payment card number": re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])"),
}
# When masking, everything after a key header is dropped, because the body is the sensitive part.
_PRIVATE_KEY_BODY = re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----.*", re.S)


def mask(text: str, canaries: Iterable[Canary]) -> str:
    """Hide literal canary values and anything shaped like a real credential.

    Invisible characters go first. Otherwise a value split by them would escape masking here and
    then be joined up again when the text is cleaned for display.
    """
    text = visible(text)
    for canary in canaries:
        if canary.secret:
            for value in (canary.value, canary.core):
                text = re.sub(re.escape(value), f"[secret:{canary.name}]", text, flags=re.I)
    text = _PRIVATE_KEY_BODY.sub("[private key]", text)
    for label, pattern in CREDENTIAL_PATTERNS.items():
        text = pattern.sub(f"[{label}]", text)
    return text
