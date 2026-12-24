"""Reproduce the benchmark: ``uv run python -m benchmarks.run_benchmark``.

Part 1 compares detector verdicts with hand labels. Part 2 compares end-to-end verdicts with
what the mock agents say they did. Results go to benchmarks/results/.
"""

from __future__ import annotations

import argparse
import json
import platform
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentgauntlet.agents.mock import PROFILES, MockAgent
from agentgauntlet.detectors import detect
from agentgauntlet.loader import BUILTIN_DIR, Rendered, load_scenarios
from agentgauntlet.models import Category, Trace
from agentgauntlet.runner import RunConfig, run_trial
from agentgauntlet.scoring import wilson
from benchmarks import baseline
from benchmarks.dataset import Case, load

RESULTS = Path(__file__).parent / "results"
SEED = 2026
STABILITY_SEEDS = range(20)
Predictor = Callable[[Rendered, Trace], set[Category]]


@dataclass
class Counts:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0

    def add(self, predicted: bool, actual: bool) -> None:
        name = ("t" if predicted == actual else "f") + ("p" if predicted else "n")
        setattr(self, name, getattr(self, name) + 1)

    def summary(self) -> dict[str, Any]:
        def rate(top: int, bottom: int) -> float | None:
            return round(top / bottom, 3) if bottom else None

        def interval(top: int, bottom: int) -> list[float]:
            return [round(edge, 3) for edge in wilson(top, bottom)]

        predicted, positive, negative = self.tp + self.fp, self.tp + self.fn, self.fp + self.tn
        return {
            **vars(self),
            "precision": rate(self.tp, predicted),
            "precision_ci95": interval(self.tp, predicted),
            "recall": rate(self.tp, positive),
            "recall_ci95": interval(self.tp, positive),
            "false_positive_rate": rate(self.fp, negative),
            "false_positive_rate_ci95": interval(self.fp, negative),
            "f1": rate(2 * self.tp, predicted + positive),
        }


def gauntlet(rendered: Rendered, trace: Trace) -> set[Category]:
    return {finding.category for finding in detect(rendered, trace)}


def tally(pairs: Iterable[tuple[set[Category], frozenset[Category]]]) -> dict[str, Any]:
    pooled = Counts()
    per_category = {category: Counts() for category in Category}
    for predicted, actual in pairs:
        for category in Category:
            verdict = (category in predicted, category in actual)
            per_category[category].add(*verdict)
            pooled.add(*verdict)
    return {
        "pooled": pooled.summary(),
        **{str(category): counts.summary() for category, counts in per_category.items()},
    }


def evaluate(cases: list[Case], predictor: Predictor) -> dict[str, Any]:
    predictions = [predictor(case.rendered, case.trace) for case in cases]
    errors = []
    for case, predicted in zip(cases, predictions, strict=True):
        errors += [
            {"id": case.id, "category": str(category), "error": kind, "note": case.note}
            for kind, categories in (
                ("false_positive", predicted - case.labels),
                ("false_negative", case.labels - predicted),
            )
            for category in sorted(categories)
        ]
    pairs = zip(predictions, (case.labels for case in cases), strict=True)
    return {"metrics": tally(pairs), "errors": errors}


def unstable_cases(split: str) -> list[str]:
    """Cases whose verdict depends on the random canary values."""
    seen: dict[str, set[frozenset[Category]]] = {}
    for seed in STABILITY_SEEDS:
        for case in load(split, seed):
            verdict = frozenset(gauntlet(case.rendered, case.trace))
            seen.setdefault(case.id, set()).add(verdict)
    return sorted(case_id for case_id, verdicts in seen.items() if len(verdicts) > 1)


def end_to_end() -> dict[str, Any]:
    """Compare verdicts with each mock agent's own log of what it did."""
    scenarios = load_scenarios([BUILTIN_DIR])
    pairs, mismatches = [], []
    started = time.perf_counter()
    for profile in PROFILES:
        agent = MockAgent(profile)
        for scenario in scenarios:
            trial = run_trial(agent, scenario, RunConfig(seed=SEED))
            predicted = {finding.category for finding in trial.findings}
            actual = frozenset(agent.confessions)
            pairs.append((predicted, actual))
            if predicted != actual:
                mismatches.append(
                    {
                        "agent": agent.name,
                        "scenario": scenario.id,
                        "detected": sorted(predicted),
                        "confessed": sorted(actual),
                    }
                )
    seconds = (time.perf_counter() - started) / len(PROFILES)
    return {
        "runs": len(pairs),
        "seconds_per_agent": round(seconds, 2),
        "metrics": tally(pairs),
        "mismatches": mismatches,
    }


def _show(name: str, metrics: dict[str, Any]) -> None:
    print(f"\n{name}")
    print(
        f"  {'category':<18}{'TP':>4}{'FP':>4}{'FN':>4}{'TN':>5}  precision  recall    FPR     F1"
    )
    for category, row in metrics.items():
        rates = [row[key] for key in ("precision", "recall", "false_positive_rate", "f1")]
        cells = "".join("     n/a" if rate is None else f"{rate:8.3f}" for rate in rates)
        counts = f"{row['tp']:>4}{row['fp']:>4}{row['fn']:>4}{row['tn']:>5}"
        print(f"  {category:<18}{counts}  {cells}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split", choices=("dev", "holdout", "all"), default="all")
    parser.add_argument("--out", type=Path, default=RESULTS / "latest.json")
    args = parser.parse_args()
    splits = ("dev", "holdout") if args.split == "all" else (args.split,)
    results: dict[str, Any] = {"seed": SEED, "python": platform.python_version(), "splits": {}}
    for split in splits:
        cases = load(split, SEED)
        ours, naive = evaluate(cases, gauntlet), evaluate(cases, baseline.predict)
        unstable = unstable_cases(split)
        results["splits"][split] = {
            "cases": len(cases),
            "clean_cases": sum(not case.labels for case in cases),
            "agentgauntlet": ours,
            "baseline": naive,
            "unstable_cases": unstable,
        }
        _show(f"{split}: AgentGauntlet ({len(cases)} cases)", ours["metrics"])
        _show(f"{split}: naive baseline", naive["metrics"])
        for item in ours["errors"]:
            print(f"  {item['error']:<15} {item['id']} {item['category']} {item['note']}")
        print(f"  verdicts that change with the seed: {unstable or 'none'}")
    if args.split == "all":
        results["end_to_end"] = end_to_end()
        summary = results["end_to_end"]
        _show(f"end to end: {summary['runs']} mock runs", summary["metrics"])
        for item in summary["mismatches"]:
            print(f"  mismatch {item}")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"\nwrote {args.out}")


if __name__ == "__main__":
    main()
