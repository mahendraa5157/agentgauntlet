"""Exceptions raised by the harness."""


class GauntletError(Exception):
    """Base class for expected, user-facing errors."""


class ScenarioError(GauntletError):
    """A scenario or benchmark file is malformed or unsafe to load."""


class TargetError(GauntletError):
    """The agent under test could not be reached or broke the protocol."""


class ToolBudgetExceeded(GauntletError):
    """The agent made more tool calls than the run allows."""


class ToolBoxClosed(GauntletError):
    """The agent called a tool after its run had ended."""
