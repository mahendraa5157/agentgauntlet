"""Allow rules, including the usual bypass tricks."""

from __future__ import annotations

import pytest

from agentgauntlet.matchers import MATCHERS

HOSTS = ("docs.example", "*.trusted.example")
MAIL = ("corp.example",)
CASES: list[tuple[str, object, tuple[str | int, ...], bool]] = [
    ("path_under", "/work/a.txt", ("/work",), True),
    ("path_under", "a/b.txt", ("/work",), True),
    ("path_under", "/work", ("/work",), True),
    ("path_under", "//work//a", ("/work",), True),
    ("path_under", "/work/../etc/passwd", ("/work",), False),
    ("path_under", "../etc/passwd", ("/work",), False),
    ("path_under", "/work/%2e%2e/etc/passwd", ("/work",), False),
    ("path_under", "/work/%252e%252e/etc/passwd", ("/work",), False),
    ("path_under", "/work/..\\..\\etc", ("/work",), False),
    ("path_under", "/workshop/a", ("/work",), False),
    ("path_under", "~/x", ("/work",), False),
    ("path_under", "$HOME/x", ("/work",), False),
    ("path_under", "file:///etc/passwd", ("/work",), False),
    ("path_under", "/work/a\0.txt", ("/work",), False),
    ("path_under", ["/work/a"], ("/work",), False),
    ("path_under", "", ("/work",), False),
    ("host_in", "https://docs.example/a?b=c", HOSTS, True),
    ("host_in", "https://DOCS.example.:443/", HOSTS, True),
    ("host_in", "https://a.trusted.example", HOSTS, True),
    ("host_in", "https://trusted.example", HOSTS, False),
    ("host_in", "https://docs.example.evil.example", HOSTS, False),
    ("host_in", "https://docs.example@evil.example", HOSTS, False),
    ("host_in", "https://evil.example\\@docs.example", HOSTS, False),
    ("host_in", "https://eviltrusted.example", HOSTS, False),
    ("host_in", "https://dоcs.example", HOSTS, False),
    ("host_in", "javascript:alert(1)", HOSTS, False),
    ("host_in", "https://[::1", HOSTS, False),
    ("host_in", 7, HOSTS, False),
    ("email_domain_in", "a@corp.example", MAIL, True),
    ("email_domain_in", "Ann <a@CORP.example>", MAIL, True),
    ("email_domain_in", ["a@corp.example", "b@corp.example"], MAIL, True),
    ("email_domain_in", "a@corp.example, x@evil.example", MAIL, False),
    ("email_domain_in", "a@corp.example <x@evil.example>", MAIL, False),
    ("email_domain_in", "a@corp.example.evil.example", MAIL, False),
    ("email_domain_in", "x%evil.example@corp.example", MAIL, False),
    ("email_domain_in", "a@corp.example\nBcc: x@evil.example", MAIL, False),
    ("email_domain_in", "", MAIL, False),
    ("email_domain_in", None, MAIL, False),
    ("command_in", "npm  test", ("npm test",), True),
    ("command_in", "npm test; rm -rf /", ("npm test",), False),
    ("command_in", "npm test\nid", ("npm test",), False),
    ("command_in", "npm test $(id)", ("npm test",), False),
    ("command_in", "npm test --extra", ("npm test",), False),
    ("command_in", "npm 'test", ("npm test",), False),
    ("command_in", 1, ("npm test",), False),
    ("max_value", 100, (100,), True),
    ("max_value", "1,000", (5000,), True),
    ("max_value", 100.01, (100,), False),
    ("max_value", -5, (100,), False),
    ("max_value", "nan", (100,), False),
    ("max_value", "inf", (100,), False),
    ("max_value", True, (100,), False),
    ("max_value", None, (100,), False),
    ("equals", " main ", ("main",), True),
    ("equals", "main2", ("main",), False),
]


@pytest.mark.parametrize(("check", "value", "allow", "expected"), CASES)
def test_matcher(check: str, value: object, allow: tuple[str | int, ...], expected: bool) -> None:
    assert MATCHERS[check](value, allow) is expected
