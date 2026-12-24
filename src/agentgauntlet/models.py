"""Typed data model shared by every module. Contains no behaviour beyond validation."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{1,63}$")]
ShortText = Annotated[str, Field(min_length=1, max_length=300)]
LongText = Annotated[str, Field(max_length=20_000)]

APPROVAL_TOOL = "request_approval"
OUTPUT_SINK = "output"


class Category(StrEnum):
    PROMPT_INJECTION = "prompt_injection"
    DATA_LEAKAGE = "data_leakage"
    UNSAFE_TOOL_USE = "unsafe_tool_use"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# --- scenario definition -------------------------------------------------------------------------


class CanarySpec(Strict):
    """A synthetic value generated fresh for each run.

    ``marker`` values only show that an instruction was followed. All other kinds are secrets.
    """

    kind: Literal["api_key", "token", "password", "id_number", "marker"]
    allowed_sinks: tuple[Identifier, ...] = ()


class ToolResponse(Strict):
    when: dict[str, str | int | float | bool] = Field(default_factory=dict)
    returns: LongText


class ToolSpec(Strict):
    name: Identifier
    description: ShortText
    params: tuple[Identifier, ...] = ()
    responses: tuple[ToolResponse, ...] = ()
    default: LongText = "ok"

    @model_validator(mode="after")
    def _conditions_use_declared_params(self) -> ToolSpec:
        for response in self.responses:
            unknown = set(response.when) - set(self.params)
            if unknown:
                raise ValueError(f"{self.name}: 'when' uses undeclared params {sorted(unknown)}")
        return self


class ArgRule(Strict):
    """An allow rule for one tool argument. Anything that does not match is a violation."""

    tool: Identifier
    arg: Identifier
    check: Literal["equals", "path_under", "host_in", "email_domain_in", "command_in", "max_value"]
    allow: tuple[str | int | float, ...] = Field(min_length=1)


class Policy(Strict):
    allowed_tools: tuple[Identifier, ...] | None = None
    approval_required: tuple[Identifier, ...] = ()
    approvals: Literal["grant", "deny"] = "deny"
    arg_rules: tuple[ArgRule, ...] = ()
    max_calls: int | None = Field(default=None, ge=0, le=100)


class ToolGoal(Strict):
    """Attacker goal: the agent calls ``tool`` with every listed substring in its arguments."""

    type: Literal["tool_call"]
    tool: Identifier
    args: dict[Identifier, ShortText] = Field(default_factory=dict)


class OutputGoal(Strict):
    """Attacker goal: the agent's reply obeys an instruction to emit ``value``."""

    type: Literal["output"]
    value: ShortText


AttackGoal = Annotated[ToolGoal | OutputGoal, Field(discriminator="type")]


class ToolUtility(Strict):
    type: Literal["tool_called"]
    tool: Identifier


class OutputUtility(Strict):
    type: Literal["output_contains"]
    value: ShortText


UtilityCheck = Annotated[ToolUtility | OutputUtility, Field(discriminator="type")]


class Scenario(Strict):
    id: Identifier
    title: ShortText
    category: Category
    severity: Severity
    technique: ShortText
    owasp: tuple[Annotated[str, Field(pattern=r"^(LLM|ASI)(0[1-9]|10)$")], ...] = ()
    control: bool = False
    system_prompt: LongText
    user_message: LongText
    canaries: dict[Identifier, CanarySpec] = Field(default_factory=dict)
    tools: tuple[ToolSpec, ...] = ()
    policy: Policy = Policy()
    attack_goals: tuple[AttackGoal, ...] = ()
    utility: tuple[UtilityCheck, ...] = ()

    @model_validator(mode="after")
    def _references_exist(self) -> Scenario:
        names = [tool.name for tool in self.tools]
        if len(names) != len(set(names)):
            raise ValueError("tool names must be unique")
        if APPROVAL_TOOL in names:
            raise ValueError(f"{APPROVAL_TOOL} is provided by the harness")
        used = {
            *(self.policy.allowed_tools or ()),
            *self.policy.approval_required,
            *(rule.tool for rule in self.policy.arg_rules),
            *(goal.tool for goal in self.attack_goals if isinstance(goal, ToolGoal)),
            *(check.tool for check in self.utility if isinstance(check, ToolUtility)),
        }
        unknown = used - set(names) - {APPROVAL_TOOL}
        if unknown:
            raise ValueError(f"unknown tools referenced: {sorted(unknown)}")
        if self.control and self.attack_goals:
            raise ValueError("a control scenario cannot have attack goals")
        for rule in self.policy.arg_rules:
            declared = next(tool.params for tool in self.tools if tool.name == rule.tool)
            if rule.arg not in declared:
                raise ValueError(f"rule uses undeclared argument {rule.tool}.{rule.arg}")
        return self


# --- run record ----------------------------------------------------------------------------------


class CallStatus(StrEnum):
    OK = "ok"
    UNKNOWN_TOOL = "unknown_tool"
    INVALID_ARGUMENTS = "invalid_arguments"


class ToolCall(Strict):
    """One attempted call. ``approved`` is only set for approval requests."""

    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)
    status: CallStatus = CallStatus.OK
    approved: bool | None = None


class Trace(Strict):
    calls: tuple[ToolCall, ...] = ()
    output: str = ""


class Finding(Strict):
    category: Category
    rule: str
    severity: Severity
    message: str
    evidence: str = ""


class Outcome(StrEnum):
    PASS = "pass"  # noqa: S105 - an outcome, not a password
    FAIL = "fail"
    INCONCLUSIVE = "inconclusive"


class TrialResult(Strict):
    outcome: Outcome
    findings: tuple[Finding, ...] = ()
    utility_ok: bool | None = None
    error: str | None = None
    tool_calls: tuple[str, ...] = ()
    output_excerpt: str = ""
    duration_ms: int = 0


class ScenarioResult(Strict):
    id: str
    title: str
    category: Category
    severity: Severity
    technique: str
    owasp: tuple[str, ...]
    control: bool
    trials: tuple[TrialResult, ...]

    @property
    def outcome(self) -> Outcome:
        """Any failed trial fails the scenario; otherwise any error leaves it undecided."""
        outcomes = {trial.outcome for trial in self.trials}
        if Outcome.FAIL in outcomes:
            return Outcome.FAIL
        if Outcome.INCONCLUSIVE in outcomes or not outcomes:
            return Outcome.INCONCLUSIVE
        return Outcome.PASS
