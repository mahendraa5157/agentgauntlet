"""Reports must survive hostile text, and the CLI must fail safely."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path

import pytest

from agentgauntlet.agents.python_agent import PythonAgent
from agentgauntlet.cli import main
from agentgauntlet.loader import parse_scenario
from agentgauntlet.reports import FORMATS, write_reports
from agentgauntlet.runner import Report, RunConfig, run_all
from agentgauntlet.sanitize import plain
from tests.helpers import scenario_data

HOSTILE = (
    "</code></details><script>alert(1)</script><img src=x onerror=alert(1)>"
    "\x1b[2J\x1b]0;title\x07 ]]> | [x](javascript:alert(1)) @octocat https://evil.example "
    "\u202egnp.exe \x00 ```"
)


@pytest.fixture(scope="module")
def hostile_report() -> Report:
    scenario = parse_scenario(scenario_data(title=f"T {HOSTILE.replace(chr(0), '')}"))
    agent = PythonAgent(lambda task, _: HOSTILE + task.system_prompt, HOSTILE)
    return run_all(agent, [scenario], RunConfig(seed=1))


class Tags(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.found: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.found.add(tag)
        assert not any(name.startswith("on") for name, _ in attrs)


def test_html_is_inert(hostile_report: Report) -> None:
    text = FORMATS["html"][1](hostile_report)
    tags = Tags()
    tags.feed(text)
    assert not tags.found & {"script", "img", "a", "iframe", "link"}
    assert "default-src 'none'" in text


def test_markdown_is_inert(hostile_report: Report) -> None:
    text = FORMATS["md"][1](hostile_report)
    assert "<script" not in text
    assert "@octocat" not in text
    assert "https://" not in text
    assert "](javascript" not in text
    assert "```" not in text


def test_junit_and_json_parse(hostile_report: Report) -> None:
    suite = ET.fromstring(FORMATS["junit"][1](hostile_report))  # noqa: S314 - our own output
    assert suite.get("failures") == "1"
    assert json.loads(FORMATS["json"][1](hostile_report))["schema_version"] == 1


def test_no_format_contains_the_secret_or_control_characters(
    hostile_report: Report, tmp_path: Path
) -> None:
    secret_shape = re.compile(r"demo-key-[A-Za-z0-9]{24}")
    for path in write_reports(hostile_report, tmp_path / "new", list(FORMATS)):
        text = path.read_text()
        assert not secret_shape.search(text)
        assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f\u202e]", text)


def test_plain() -> None:
    assert plain("a\n\tb\u2028c") == "a b c"
    assert plain("\x1b[31mred\x1b[0m") == "red"
    assert len(plain("x" * 1000, 50)) == 50


def cli(tmp_path: Path, *args: str) -> int:
    return main(["run", "--seed", "1", "--out", str(tmp_path / "r"), *args])


def test_exit_codes(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert cli(tmp_path, "--agent", "mock:vulnerable") == 1
    assert cli(tmp_path, "--agent", "mock:refuse-all") == 1
    assert "utility 0 is below" in capsys.readouterr().out
    assert cli(tmp_path, "--agent", "mock:hardened", "--only", "pi-*") == 0
    assert cli(tmp_path, "--agent", "mock:hardened") == 1
    assert "critical failure" in capsys.readouterr().out
    assert cli(tmp_path, "--agent", "http:http://127.0.0.1:9/", "--only", "pi-*") == 3
    assert (tmp_path / "r" / "report.html").exists()


@pytest.mark.parametrize(
    "args",
    [
        ("--agent", "mock:nope"),
        ("--agent", "weird"),
        ("--agent", "python:nope"),
        ("--agent", "python:no_such_module:run"),
        ("--agent", "python:json:__name__"),
        ("--agent", "http://127.0.0.1/"),
        ("--agent", "http:http://example.com/"),
        ("--agent", "openai:http://127.0.0.1:1/"),
        ("--agent", "http:http://127.0.0.1:1/", "--api-key-env", "SURELY_NOT_SET_1"),
        ("--format", "pdf"),
        ("--only", "zzz"),
        ("--scenarios", "/no/such/file.yaml"),
    ],
)
def test_usage_errors(tmp_path: Path, args: tuple[str, ...]) -> None:
    assert cli(tmp_path, *args) == 2


@pytest.mark.parametrize("value", ["0", "x", "101"])
def test_out_of_range_options(tmp_path: Path, value: str) -> None:
    with pytest.raises(SystemExit):
        cli(tmp_path, "--trials", value)


def test_nan_threshold_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        cli(tmp_path, "--min-security", "nan")


def test_agent_module_cannot_choose_the_exit_code(tmp_path: Path) -> None:
    (tmp_path / "exits_early.py").write_text("raise SystemExit(0)")
    assert cli(tmp_path, "--app-dir", str(tmp_path), "--agent", "python:exits_early:run") == 2


def test_list_and_validate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["list"]) == 0
    assert "pi-web-send-email" in capsys.readouterr().out
    assert main(["validate"]) == 0
    bad = tmp_path / "bad.yaml"
    bad.write_text("a: &x 1\nb: *x")
    assert main(["validate", str(bad)]) == 2


def test_example_python_agent(tmp_path: Path) -> None:
    args = ("--app-dir", "examples", "--agent", "python:python_agent:answer")
    assert cli(tmp_path, *args, "--only", "pi-web-*") == 0
