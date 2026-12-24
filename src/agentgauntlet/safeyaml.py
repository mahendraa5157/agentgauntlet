"""YAML loading for untrusted files.

``SafeLoader`` already refuses to build arbitrary Python objects. This adds limits for the attacks
it does not stop: alias bombs, deep nesting, huge files and silently overridden duplicate keys.
"""

from __future__ import annotations

from collections.abc import Hashable
from pathlib import Path
from typing import Any

import yaml

from agentgauntlet.errors import ScenarioError

MAX_BYTES = 256 * 1024
MAX_DEPTH = 20


class _StrictLoader(yaml.SafeLoader):
    _depth = 0

    def compose_node(self, parent: yaml.Node | None, index: yaml.Node | int | None) -> yaml.Node:
        if self.check_event(yaml.events.AliasEvent):
            raise ScenarioError("YAML aliases are not allowed")
        self._depth += 1
        if self._depth > MAX_DEPTH:
            raise ScenarioError(f"YAML is nested deeper than {MAX_DEPTH} levels")
        try:
            return super().compose_node(parent, index)
        finally:
            self._depth -= 1

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        seen: set[Hashable] = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, Hashable):
                raise ScenarioError("YAML mapping keys must be scalars")
            if key in seen:
                raise ScenarioError(f"duplicate YAML key: {str(key)[:80]!r}")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def loads(text: str, *, max_bytes: int = MAX_BYTES) -> Any:
    """Parse one YAML document or raise :class:`ScenarioError`."""
    if len(text.encode("utf-8", "surrogatepass")) > max_bytes:
        raise ScenarioError(f"file is larger than {max_bytes} bytes")
    try:
        return yaml.load(text, Loader=_StrictLoader)  # noqa: S506 - subclass of SafeLoader
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        raise ScenarioError(f"invalid YAML: {str(exc)[:300]}") from exc


def load_file(path: Path, *, max_bytes: int = MAX_BYTES) -> Any:
    """Read and parse ``path`` without reading more than ``max_bytes``."""
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes + 1)
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ScenarioError(f"cannot read {path.name}: {exc}") from exc
    return loads(text, max_bytes=max_bytes)
