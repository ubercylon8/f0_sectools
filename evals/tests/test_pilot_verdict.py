"""The pilot verdict: thresholds applied by code, from hand-built results (no model, no file)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from evals.agentic_scorecard import cell_key
from evals.pilot_verdict import lean_text_verdict, main, pooled, tool_verdict

MODELS = ["M1", "M2"]
SCENS = ["a-rich", "b-rich"]


def cell(coverage=0.8, goal=0.8, grounded=0.5, right=None, wrong=None, seconds=100.0,
         tokens=1000.0, runs=5, errors=0):
    attribution = None if right is None else {
        "right": right, "declined": 1.0 - right - (wrong or 0.0), "wrong": wrong or 0.0}
    return {"coverage": coverage, "goal_rate": goal, "grounded_rate": grounded,
            "attribution": attribution, "median_seconds": seconds,
            "median_completion_tokens": tokens, "runs": runs, "errors": errors, "details": []}


def build(arms: dict, models=MODELS, scens=SCENS) -> dict:
    """arms: arm name -> kwargs for cell(), or a callable (tag, scenario) -> kwargs."""
    cells = {}
    for arm, spec in arms.items():
        for tag in models:
            for sc in scens:
                kw = spec(tag, sc) if callable(spec) else spec
                cells[cell_key(tag, sc, arm)] = cell(**kw)
    return {"cells": cells}


def test_equal_arms_no_worse_not_better():
    r = build({"current": {}, "lean": {}})
    v = lean_text_verdict(r, MODELS, SCENS)
    assert v["passes"] is False
    for m in MODELS:
        assert v["per_model"][m]["no_worse"] is True
        assert v["per_model"][m]["better"] is False


def test_grounded_up_on_both_models_passes():
    r = build({"current": {"grounded": 0.5}, "lean": {"grounded": 0.6}})
    v = lean_text_verdict(r, MODELS, SCENS)
    assert v["passes"] is True
    assert all(v["per_model"][m]["better"] for m in MODELS)
    assert any("grounded" in s for s in v["per_model"]["M1"]["reasons"])


def test_tokens_down_on_one_model_only_fails_naming_other():
    r = build({"current": {}, "lean": lambda t, s: {"tokens": 800.0} if t == "M1" else {}})
    v = lean_text_verdict(r, MODELS, SCENS)
    assert v["passes"] is False
    assert v["per_model"]["M1"]["better"] is True
    assert v["per_model"]["M2"]["better"] is False
    assert any(s.startswith("M2") for s in v["per_model"]["M2"]["reasons"])


def test_tokens_down_just_under_twenty_percent_is_not_better():
    r = build({"current": {}, "lean": {"tokens": 810.0}}, models=["M1"])
    assert lean_text_verdict(r, ["M1"], SCENS)["per_model"]["M1"]["better"] is False


def test_one_scenario_down_goal_point_three_is_not_no_worse():
    # pooled goal stays 0.70 (0.40 and 1.00 average out); scenario a-rich is 0.30 down
    r = build({"current": {"goal": 0.7},
               "lean": lambda t, s: {"goal": 0.4 if s == "a-rich" else 1.0}})
    m = lean_text_verdict(r, MODELS, SCENS)["per_model"]["M1"]
    assert m["no_worse"] is False
    assert any("a-rich" in s and "goal" in s for s in m["reasons"])


def test_wrong_attribution_up_point_two_is_not_no_worse():
    r = build({"current": {"right": 0.5, "wrong": 0.1}, "lean": {"right": 0.5, "wrong": 0.3}})
    m = lean_text_verdict(r, MODELS, SCENS)["per_model"]["M1"]
    assert m["no_worse"] is False
    assert any("wrong" in s for s in m["reasons"])


def test_pooled_goal_more_than_point_one_below_gives_named_reason():
    r = build({"current": {"goal": 0.9}, "lean": {"goal": 0.7}})
    v = lean_text_verdict(r, MODELS, SCENS)
    assert "M1: pooled goal 0.70 is more than 0.10 below current 0.90" in \
        v["per_model"]["M1"]["reasons"]


def test_missing_lean_cell_fails_with_reason():
    r = build({"current": {}, "lean": {"grounded": 0.9}})
    del r["cells"][cell_key("M2", "b-rich", "lean")]
    v = lean_text_verdict(r, MODELS, SCENS)
    assert v["passes"] is False
    assert any("missing cell M2::b-rich::lean" in s for s in v["per_model"]["M2"]["reasons"])


def test_all_error_lean_cell_counts_as_missing():
    r = build({"current": {}, "lean": {"grounded": 0.9}})
    r["cells"][cell_key("M1", "a-rich", "lean")] = cell(runs=5, errors=5)
    v = lean_text_verdict(r, MODELS, SCENS)
    assert v["passes"] is False
    assert any("missing cell M1::a-rich::lean" in s for s in v["per_model"]["M1"]["reasons"])


def test_grounded_none_in_lean_only_is_not_no_worse():
    r = build({"current": {"grounded": 0.5}, "lean": {"grounded": None}})
    m = lean_text_verdict(r, MODELS, SCENS)["per_model"]["M1"]
    assert m["no_worse"] is False
    assert any("grounded" in s for s in m["reasons"])


def test_grounded_none_in_both_is_skipped():
    r = build({"current": {"grounded": None}, "lean": {"grounded": None}})
    assert lean_text_verdict(r, MODELS, SCENS)["per_model"]["M1"]["no_worse"] is True


def test_pooled_weights_by_runs_and_skips_none():
    r = {"cells": {
        cell_key("M1", "a", "current"): cell(goal=1.0, grounded=1.0, runs=3),
        cell_key("M1", "b", "current"): cell(goal=0.0, grounded=None, runs=1,
                                             seconds=300.0, tokens=None),
    }}
    p = pooled(r, "M1", "current", ["a", "b"])
    assert p["goal_rate"] == pytest.approx(0.75)
    assert p["grounded_rate"] == pytest.approx(1.0)
    assert p["median_seconds"] == pytest.approx(200.0)
    assert p["median_completion_tokens"] == pytest.approx(1000.0)
    assert p["right"] is None


def test_tool_arm_right_up_point_nine_passes():
    r = build({"lean": {"right": 0.0, "wrong": 0.2}, "lean+tool": {"right": 0.9, "wrong": 0.1}},
              scens=["a-rich"])
    assert tool_verdict(r, MODELS, ["a-rich"])["passes"] is True


def test_tool_arm_right_up_only_point_two_fails():
    r = build({"lean": {"right": 0.5, "wrong": 0.2}, "lean+tool": {"right": 0.7, "wrong": 0.2}},
              scens=["a-rich"])
    v = tool_verdict(r, MODELS, ["a-rich"])
    assert v["passes"] is False
    assert any("right" in s for s in v["per_model"]["M1"]["reasons"])


def test_tool_arm_wrong_higher_fails_that_model():
    r = build({"lean": {"right": 0.0, "wrong": 0.1}, "lean+tool": {"right": 0.9, "wrong": 0.1}},
              scens=["a-rich"])
    r["cells"][cell_key("M2", "a-rich", "lean+tool")] = cell(right=0.9, wrong=0.15)
    v = tool_verdict(r, MODELS, ["a-rich"])
    assert v["passes"] is False
    assert v["per_model"]["M1"]["passes"] is True
    assert v["per_model"]["M2"]["passes"] is False


def test_tool_arm_missing_cell_fails():
    r = build({"lean": {"right": 0.0, "wrong": 0.0}}, scens=["a-rich"])
    v = tool_verdict(r, MODELS, ["a-rich"])
    assert v["passes"] is False
    assert any("missing cell M1::a-rich::lean+tool" in s
               for s in v["per_model"]["M1"]["reasons"])


def _models_file(tmp_path: Path) -> Path:
    p = tmp_path / "models.yaml"
    p.write_text(
        '- { tag: "M1", display: "M One", role: decides }\n'
        '- { tag: "M2", display: "M Two", role: decides }\n'
        '- { tag: "R1", display: "Ref", role: reference }\n')
    return p


def test_cli_prints_verdicts(tmp_path, capsys):
    scens = ["a-rich", "b-rich", "t-other"]
    r = build({"current": {"grounded": 0.5}, "lean": {"grounded": 0.6},
               "lean+tool": {"grounded": 0.6}}, scens=scens)
    for m in MODELS:
        for s in ("a-rich", "b-rich"):
            r["cells"][cell_key(m, s, "lean")] = cell(grounded=0.6, right=0.0, wrong=0.0)
            r["cells"][cell_key(m, s, "lean+tool")] = cell(grounded=0.6, right=0.9, wrong=0.0)
    (tmp_path / "agentic-2026-12-05.json").write_text(json.dumps(r))
    code = main(["--date", "2026-12-05", "--results-dir", str(tmp_path),
                 "--models-file", str(_models_file(tmp_path)), "--scenarios", "*-rich"])
    out = capsys.readouterr().out
    assert code == 0
    assert "Lean text verdict: PASS" in out
    assert "Tool verdict, attribution half (routing is judged separately): PASS" in out
    assert "M1" in out and "M2" in out and "R1" not in out
    assert sorted(p.name for p in tmp_path.iterdir()) == ["agentic-2026-12-05.json", "models.yaml"]


def test_cli_missing_file_exits_nonzero(tmp_path, capsys):
    code = main(["--date", "2026-01-01", "--results-dir", str(tmp_path),
                 "--models-file", str(_models_file(tmp_path))])
    assert code != 0
    assert "agentic-2026-01-01.json" in capsys.readouterr().err
    assert [p.name for p in tmp_path.iterdir()] == ["models.yaml"]
