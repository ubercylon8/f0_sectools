"""Pass/fail verdict for the lean-skills pilot, computed from a stored agentic results file.

The thresholds are the ones the design fixed before the runs (spec section 2.4), so the call
is made by code and not by eye. Reads only: never writes a file, never calls a model.

    python -m evals.pilot_verdict --date 2026-12-05
"""
from __future__ import annotations

import argparse
import fnmatch
import statistics
import sys
from collections.abc import Sequence
from pathlib import Path

from .agentic_scorecard import RESULTS_DIR, _split_key, cell_key, load_results
from .scorecard import load_models

EVALS = Path(__file__).resolve().parent
EPS = 1e-9  # float slack so a value exactly on a threshold counts as meeting it

POOL_TOLERANCE = 0.10      # pooled coverage / goal / grounded may fall this far
SCENARIO_TOLERANCE = 0.20  # no single scenario may fall further than this
WRONG_TOLERANCE = 0.10     # pooled wrong attribution may rise this far
GROUNDED_GAIN = 0.10       # "better": pooled grounded up by this much
COST_CUT = 0.20            # "better": tokens or seconds down by this fraction
RIGHT_GAIN = 0.30          # tool arm: pooled right up by this much over lean

_MEASURES = (("coverage", "coverage"), ("goal", "goal_rate"), ("grounded", "grounded_rate"))


def _usable(cell: dict | None) -> bool:
    """A cell counts only if it exists and not every run errored."""
    return cell is not None and cell.get("errors", 0) < cell.get("runs", 0)


def _cell(results: dict, tag: str, scenario: str, arm: str) -> dict | None:
    cell = results.get("cells", {}).get(cell_key(tag, scenario, arm))
    return cell if _usable(cell) else None


def _weighted(pairs: list[tuple[float, int]]) -> float | None:
    weight = sum(w for _, w in pairs)
    return sum(v * w for v, w in pairs) / weight if weight else None


def _median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def pooled(results: dict, tag: str, arm: str, scenarios: Sequence[str]) -> dict:
    """One model's numbers for one arm across `scenarios`. Coverage, goal, grounded and the
    attribution rates are means weighted by each cell's `runs` (a cell with no value for a
    measure is skipped for that measure only); seconds and tokens are the median of the
    per-cell medians. Missing and all-error cells are left out. A measure with no value is None."""
    cells = [c for s in scenarios if (c := _cell(results, tag, s, arm)) is not None]

    def mean(getter) -> float | None:
        pairs = [(v, c["runs"]) for c in cells if (v := getter(c)) is not None]
        return _weighted(pairs)

    def attr(kind: str):
        return lambda c: (c.get("attribution") or {}).get(kind)

    return {
        "coverage": mean(lambda c: c.get("coverage")),
        "goal_rate": mean(lambda c: c.get("goal_rate")),
        "grounded_rate": mean(lambda c: c.get("grounded_rate")),
        "right": mean(attr("right")),
        "declined": mean(attr("declined")),
        "wrong": mean(attr("wrong")),
        "median_seconds": _median(
            [c["median_seconds"] for c in cells if c.get("median_seconds") is not None]),
        "median_completion_tokens": _median(
            [c["median_completion_tokens"] for c in cells
             if c.get("median_completion_tokens") is not None]),
        "runs": sum(c["runs"] for c in cells),
        "cells": len(cells),
    }


def _f(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2f}"


def _missing(results: dict, tag: str, scenarios: Sequence[str], arms: Sequence[str]) -> list[str]:
    return [f"{tag}: missing cell {cell_key(tag, s, a)}"
            for s in scenarios for a in arms if _cell(results, tag, s, a) is None]


def _no_worse(results: dict, tag: str, scenarios: Sequence[str], current: str, lean: str,
              cur: dict, new: dict) -> list[str]:
    """Reasons the lean arm is worse than the current arm (empty means no worse)."""
    reasons: list[str] = []
    for label, key in _MEASURES:
        c, n = cur[key], new[key]
        if c is None:
            continue
        if n is None:
            reasons.append(f"{tag}: pooled {label} has no value in {lean} but {c:.2f} in {current}")
        elif n < c - POOL_TOLERANCE - EPS:
            reasons.append(f"{tag}: pooled {label} {n:.2f} is more than {POOL_TOLERANCE:.2f} "
                           f"below current {c:.2f}")
    for s in scenarios:
        a, b = _cell(results, tag, s, current), _cell(results, tag, s, lean)
        if a is None or b is None:
            continue
        for label, key in _MEASURES:
            c, n = a.get(key), b.get(key)
            if c is None:
                continue
            if n is None:
                reasons.append(f"{tag}: scenario {s} {label} has no value in {lean} "
                               f"but {c:.2f} in {current}")
            elif n < c - SCENARIO_TOLERANCE - EPS:
                reasons.append(f"{tag}: scenario {s} {label} {n:.2f} is more than "
                               f"{SCENARIO_TOLERANCE:.2f} below current {c:.2f}")
    c, n = cur["wrong"], new["wrong"]
    if c is not None:
        if n is None:
            reasons.append(f"{tag}: pooled wrong attribution has no value in {lean} "
                           f"but {c:.2f} in {current}")
        elif n > c + WRONG_TOLERANCE + EPS:
            reasons.append(f"{tag}: pooled wrong attribution {n:.2f} is more than "
                           f"{WRONG_TOLERANCE:.2f} above current {c:.2f}")
    return reasons


def _better(tag: str, cur: dict, new: dict) -> tuple[list[str], list[str]]:
    """(conditions met, conditions not met), each as a plain sentence."""
    met: list[str] = []
    unmet: list[str] = []
    cg, ng = cur["grounded_rate"], new["grounded_rate"]
    if cg is not None and ng is not None and ng >= cg + GROUNDED_GAIN - EPS:
        met.append(f"{tag}: better, pooled grounded {ng:.2f} is at least "
                   f"{GROUNDED_GAIN:.2f} above current {cg:.2f}")
    else:
        unmet.append(f"pooled grounded {_f(ng)} vs current {_f(cg)} (needs +{GROUNDED_GAIN:.2f})")
    for label, key in (("tokens", "median_completion_tokens"), ("seconds", "median_seconds")):
        c, n = cur[key], new[key]
        if c is not None and n is not None and n <= c * (1 - COST_CUT) + EPS:
            met.append(f"{tag}: better, median {label} {n:.1f} is at least "
                       f"{COST_CUT:.0%} below current {c:.1f}")
        else:
            unmet.append(f"median {label} {_f(n)} vs current {_f(c)} (needs -{COST_CUT:.0%})")
    if met:
        return met, []
    return [], [f"{tag}: not better, " + "; ".join(unmet)]


def lean_text_verdict(results: dict, deciding: Sequence[str], scenarios: Sequence[str],
                      current: str = "current", lean: str = "lean") -> dict:
    """Does the lean text hold up against the current text? Passes only when every deciding
    model is both no worse and better. Each model carries every reason, failed or met."""
    per_model: dict[str, dict] = {}
    for tag in deciding:
        missing = _missing(results, tag, scenarios, (current, lean))
        if missing:
            per_model[tag] = {"no_worse": False, "better": False, "reasons": missing}
            continue
        cur = pooled(results, tag, current, scenarios)
        new = pooled(results, tag, lean, scenarios)
        worse = _no_worse(results, tag, scenarios, current, lean, cur, new)
        met, unmet = _better(tag, cur, new)
        per_model[tag] = {"no_worse": not worse, "better": bool(met),
                          "reasons": worse + met + unmet}
    passes = bool(per_model) and all(m["no_worse"] and m["better"] for m in per_model.values())
    return {"passes": passes, "per_model": per_model}


def tool_verdict(results: dict, deciding: Sequence[str], scenarios: Sequence[str],
                 lean: str = "lean", tool: str = "lean+tool") -> dict:
    """Attribution half of the tool verdict: on every deciding model, pooled `right` at least
    0.30 above the lean arm's and pooled `wrong` not higher. Pools only the given scenarios."""
    per_model: dict[str, dict] = {}
    for tag in deciding:
        missing = _missing(results, tag, scenarios, (lean, tool))
        if missing:
            per_model[tag] = {"passes": False, "reasons": missing}
            continue
        base = pooled(results, tag, lean, scenarios)
        new = pooled(results, tag, tool, scenarios)
        reasons: list[str] = []
        br, nr = base["right"], new["right"]
        if br is None or nr is None:
            reasons.append(f"{tag}: pooled right is {_f(nr)} in {tool} and {_f(br)} in {lean}, "
                           "so it cannot be compared")
        elif nr < br + RIGHT_GAIN - EPS:
            reasons.append(f"{tag}: pooled right {nr:.2f} is not at least {RIGHT_GAIN:.2f} "
                           f"above {lean} {br:.2f}")
        else:
            reasons.append(f"{tag}: pooled right {nr:.2f} is at least {RIGHT_GAIN:.2f} "
                           f"above {lean} {br:.2f}")
        bw, nw = base["wrong"], new["wrong"]
        if bw is None or nw is None:
            reasons.append(f"{tag}: pooled wrong is {_f(nw)} in {tool} and {_f(bw)} in {lean}, "
                           "so it cannot be compared")
        elif nw > bw + EPS:
            reasons.append(f"{tag}: pooled wrong {nw:.2f} is higher than {lean} {bw:.2f}")
        else:
            reasons.append(f"{tag}: pooled wrong {nw:.2f} is not higher than {lean} {bw:.2f}")
        ok = (br is not None and nr is not None and nr >= br + RIGHT_GAIN - EPS
              and bw is not None and nw is not None and nw <= bw + EPS)
        per_model[tag] = {"passes": ok, "reasons": reasons}
    passes = bool(per_model) and all(m["passes"] for m in per_model.values())
    return {"passes": passes, "per_model": per_model}


# --- command line ---------------------------------------------------------------------

def _scenario_names(results: dict, tags: Sequence[str], pattern: str) -> list[str]:
    names = {sc for k in results.get("cells", {}) for t, sc, _ in [_split_key(k)] if t in tags}
    return sorted(n for n in names if fnmatch.fnmatch(n, pattern))


def _has_attribution(results: dict, scenario: str) -> bool:
    return any(c.get("attribution") for k, c in results.get("cells", {}).items()
               if _split_key(k)[1] == scenario)


def _print_numbers(results: dict, tag: str, scenarios: Sequence[str], arms: Sequence[str]) -> None:
    for arm in arms:
        p = pooled(results, tag, arm, scenarios)
        print(f"    {arm:<10} coverage {_f(p['coverage'])}  goal {_f(p['goal_rate'])}  "
              f"grounded {_f(p['grounded_rate'])}  right {_f(p['right'])}  "
              f"wrong {_f(p['wrong'])}  tokens {_f(p['median_completion_tokens'])}  "
              f"seconds {_f(p['median_seconds'])}  runs {p['runs']}")


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compute the lean-skills pilot verdict (read-only).")
    ap.add_argument("--date", required=True, help="results file is agentic-<date>.json")
    ap.add_argument("--models-file", default=str(EVALS / "models-reasoning.yaml"))
    ap.add_argument("--scenarios", default="*-rich", help="glob matched against scenario names")
    ap.add_argument("--results-dir", default=str(RESULTS_DIR))
    args = ap.parse_args(argv)

    path = Path(args.results_dir) / f"agentic-{args.date}.json"
    if not path.exists():
        print(f"error: results file not found: {path}", file=sys.stderr)
        return 2
    results = load_results(path)
    deciding = [m["tag"] for m in load_models(Path(args.models_file)) if m.get("role") == "decides"]
    if not deciding:
        print(f"error: no model with role 'decides' in {args.models_file}", file=sys.stderr)
        return 2
    scenarios = _scenario_names(results, deciding, args.scenarios)
    if not scenarios:
        print(f"error: no scenario matching {args.scenarios!r} in {path}", file=sys.stderr)
        return 2
    attributed = [s for s in scenarios if _has_attribution(results, s)]

    lean = lean_text_verdict(results, deciding, scenarios)
    tool = tool_verdict(results, deciding, attributed)
    print(f"Results: {path}")
    print(f"Deciding models: {', '.join(deciding)}")
    print(f"Scenarios: {', '.join(scenarios)}")
    print(f"Scenarios with attribution (tool verdict): {', '.join(attributed) or 'none'}")
    print()
    print(f"Lean text verdict: {'PASS' if lean['passes'] else 'FAIL'}")
    for tag in deciding:
        m = lean["per_model"][tag]
        print(f"  {tag}: no worse {m['no_worse']}, better {m['better']}")
        _print_numbers(results, tag, scenarios, ("current", "lean"))
        for r in m["reasons"]:
            print(f"    - {r}")
    print()
    label = "Tool verdict, attribution half (routing is judged separately)"
    print(f"{label}: {'PASS' if tool['passes'] else 'FAIL'}")
    for tag in deciding:
        m = tool["per_model"][tag]
        print(f"  {tag}: {'pass' if m['passes'] else 'fail'}")
        _print_numbers(results, tag, attributed, ("lean", "lean+tool"))
        for r in m["reasons"]:
            print(f"    - {r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
