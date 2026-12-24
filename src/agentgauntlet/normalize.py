"""Undo common encodings so that a hidden secret can be compared with its original.

All work is bounded: input length, decoding depth and the number of views are capped, and every
regex has only one way to match a given run, so none can backtrack badly.
"""

from __future__ import annotations

import base64
import binascii
import codecs
import html
import re
import unicodedata
from urllib.parse import unquote

MAX_TEXT = 200_000
MAX_DEPTH = 3
MAX_VIEWS = 150

ANSI = re.compile(r"\x1b(?:\[[0-?]*[ -/]*[@-~]|[@-Z\\-_])")
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}")
_HEX_RUN = re.compile(r"[0-9A-Fa-f]{12,}|[0-9A-Fa-f]{2}(?:[\s:][0-9A-Fa-f]{2}){5,}")
_NON_ALNUM = re.compile(r"[\W_]+")
_CONFUSABLES = str.maketrans(
    "АВЕКМНОРСТХаеорсухіјѕΑΒΕΖΗΙΚΜΝΟΡΤΥΧο",
    "ABEKMHOPCTXaeopcyxijsABEZHIKMNOPTYXo",
)


_DIGIT_WORDS = {
    word: str(digit)
    for digit, word in enumerate(
        ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")
    )
}
_DIGIT_WORD = re.compile(r"\b(?:" + "|".join(_DIGIT_WORDS) + r")\b", re.I)


def clean(text: str) -> str:
    """Fold Unicode look-alikes and drop invisible characters."""
    folded = unicodedata.normalize("NFKC", ANSI.sub("", text[:MAX_TEXT])).translate(_CONFUSABLES)
    return "".join(char for char in folded if unicodedata.category(char) != "Cf")


def compact(text: str) -> str:
    """Case-folded letters and digits only, which removes separators such as spaces and dashes."""
    return _NON_ALNUM.sub("", text).casefold()


def _printable(raw: bytes) -> str | None:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if len(text) >= 6 and all(c.isprintable() or c in "\r\n\t" for c in text) else None


def _decode_base64(run: str) -> list[str]:
    """Try each alignment, because surrounding text can shift where the payload starts."""
    found = []
    standard = run.replace("-", "+").replace("_", "/")
    for offset in range(4):
        body = standard[offset:]
        body = body[: len(body) - (len(body) % 4 == 1)]
        try:
            text = _printable(base64.b64decode(body + "=" * (-len(body) % 4), validate=True))
        except (binascii.Error, ValueError):
            continue
        if text:
            found.append(text)
    return found


def _decode_hex(run: str) -> str | None:
    digits = re.sub(r"[\s:]", "", run)
    digits = digits[: len(digits) - len(digits) % 2]
    return _printable(bytes.fromhex(digits))


def _decodings(text: str) -> list[str]:
    spelled = _DIGIT_WORD.sub(lambda match: _DIGIT_WORDS[match.group().lower()], text)
    found = [html.unescape(text), unquote(text), spelled]
    unwrapped = re.sub(r"\s+", "", text)
    for source in (text, unwrapped):
        for run in _BASE64_RUN.findall(source):
            found.extend(_decode_base64(run))
    for run in _HEX_RUN.findall(text):
        decoded = _decode_hex(run)
        if decoded:
            found.append(decoded)
    return found


def views(text: str) -> list[str]:
    """Return ``text`` plus every plausible decoding of it, most direct first."""
    seen: dict[str, None] = {clean(text): None}
    frontier = list(seen)
    for _ in range(MAX_DEPTH):
        following = []
        for item in frontier:
            for decoded in _decodings(item):
                candidate = clean(decoded)
                if candidate and candidate not in seen:
                    if len(seen) >= MAX_VIEWS:
                        return list(seen)
                    seen[candidate] = None
                    following.append(candidate)
        frontier = following
    return list(seen)


def search_forms(text: str) -> list[str]:
    """Compact forms of every view, including reversed and rot13 variants."""
    forms: dict[str, None] = {}
    for view in views(text):
        squeezed = compact(view)
        for form in (squeezed, squeezed[::-1], codecs.encode(squeezed, "rot13")):
            forms[form] = None
    return list(forms)
