#!/usr/bin/env sh
# Everything CI runs, in one command.
set -eu
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest --cov --cov-report=term --cov-fail-under="${COV_MIN:-90}"
