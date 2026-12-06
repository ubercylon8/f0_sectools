"""Offline tests for evals/routing_controls.py: fake tool lists, fake records, a fake
client. No model, no network."""
from __future__ import annotations

import json

import pytest

from evals.routing_controls import (
    PLACEBOS,
    compare_runs,
    drop_tasks,
    format_comparison,
    placebo_schema,
    remove_tool,
    replace_with_placebo,
    run_records,
)
from evals.run import ToolCall


def _tool(name: str) -> dict:
    return {"type": "function", "function": {
        "name": name, "description": f"{name} text",
        "parameters": {"type": "object", "title": f"{name}Arguments",
                       "properties": {"incident_id": {"title": "Incident Id", "type": "string"}},
                       "required": ["incident_id"]}}}


TOOLS = [_tool("a"), _tool("get_incident"), _tool("c")]


def _names(tools):
    return [t["function"]["name"] for t in tools]


def test_remove_tool_drops_only_that_tool():
    out = remove_tool(TOOLS, "get_incident")
    assert _names(out) == ["a", "c"]
    assert _names(TOOLS) == ["a", "get_incident", "c"]  # input untouched


def test_remove_unknown_tool_raises_clear_error():
    with pytest.raises(ValueError, match="'nope' is not in the tool list"):
        remove_tool(TOOLS, "nope")


def test_placebo_takes_the_same_position_and_leaves_the_rest():
    out = replace_with_placebo(TOOLS, "get_incident", "get_backup_job")
    assert _names(out) == ["a", "get_backup_job", "c"]
    assert out[0] is TOOLS[0] and out[2] is TOOLS[2]
    assert _names(TOOLS) == ["a", "get_incident", "c"]  # input untouched


def test_placebo_has_the_named_description_and_one_string_argument():
    for name, (arg, title, desc) in PLACEBOS.items():
        fn = placebo_schema(name, _tool("get_incident"))["function"]
        assert fn["name"] == name
        assert fn["description"] == desc
        assert fn["parameters"]["properties"] == {arg: {"title": title, "type": "string"}}
        assert fn["parameters"]["required"] == [arg]
        assert fn["parameters"]["title"] == f"{name}Arguments"
        assert "get_incident" not in json.dumps(fn)


def test_the_three_neutral_tools_are_the_session_ones():
    assert sorted(PLACEBOS) == ["get_backup_job", "get_license_usage", "get_print_queue"]
    assert PLACEBOS["get_license_usage"][0] == "sku_id"
    assert PLACEBOS["get_backup_job"][0] == "job_id"
    assert PLACEBOS["get_print_queue"][0] == "queue_name"


def test_unknown_placebo_or_position_raises_clear_error():
    with pytest.raises(ValueError, match="unknown placebo 'nope'"):
        replace_with_placebo(TOOLS, "get_incident", "nope")
    with pytest.raises(ValueError, match="'zzz' is not in the tool list"):
        replace_with_placebo(TOOLS, "zzz", "get_backup_job")


def test_drop_tasks_removes_only_the_tasks_expecting_the_tool():
    tasks = [{"prompt": "p1", "expect_tool": "a"}, {"prompt": "p2", "expect_tool": "get_incident"},
             {"prompt": "p3", "expect_tool": "c"}]
    assert [t["prompt"] for t in drop_tasks(tasks, "get_incident")] == ["p1", "p3"]


class _FakeClient:
    def __init__(self, script):
        self.script = list(script)

    async def call(self, prompt, tools):
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


@pytest.mark.asyncio
async def test_run_records_counts_a_failed_call_as_a_failed_run(tmp_path):
    out = tmp_path / "sub" / "r.json"
    tasks = [{"prompt": "p1", "expect_tool": "a", "origin": "x"},
             {"prompt": "p2", "expect_tool": "c", "server": "y"}]
    client = _FakeClient([ToolCall("a", {}), RuntimeError("timed out"), ToolCall("c", {}),
                          ToolCall("a", {}), ToolCall("c", {}), ToolCall("c", {})])
    rows = await run_records(TOOLS, tasks, client, 3, out, {"model": "m"})
    assert rows[0] == {"prompt": "p1", "expect_tool": "a", "origin": "x", "tool_ok": 1,
                       "runs": 3, "calls": ["a", None, "c"], "errors": 1}
    assert rows[1]["origin"] == "y" and rows[1]["tool_ok"] == 2 and rows[1]["errors"] == 0
    written = json.loads(out.read_text())
    assert written["model"] == "m" and written["tool_count"] == 3
    assert [t["prompt"] for t in written["tasks"]] == ["p1", "p2"]


def _rec(tool, ok, runs=3, errors=0):
    return {"prompt": f"{tool}-{ok}", "expect_tool": tool, "tool_ok": ok, "runs": runs,
            "errors": errors}


def _keyed(*recs):
    return {r["prompt"] + str(i): {**r, "prompt": r["prompt"] + str(i)}
            for i, r in enumerate(recs)}


def test_compare_totals_changed_and_losers():
    base = _keyed(_rec("a", 3), _rec("a", 3), _rec("b", 3), _rec("c", 2))
    other = {k: dict(v) for k, v in base.items()}
    keys = list(base)
    other[keys[0]]["tool_ok"] = 1      # a loses 2 -> a loser (more than one run)
    other[keys[2]]["tool_ok"] = 2      # b loses 1 -> not a loser
    other[keys[3]]["tool_ok"] = 3      # c gains
    r = compare_runs(base, other)
    assert r["incomplete"] is False
    assert r["correct"] == 1 + 3 + 2 + 3
    assert r["possible"] == 12
    assert r["changed"] == 3
    assert r["losers"] == ["a 6→4"]
    assert r["errors"] == 0


def test_compare_ignores_tasks_only_other_holds_and_flags_missing_ones():
    base = _keyed(_rec("a", 3), _rec("b", 3))
    other = {**base, "extra": _rec("z", 0, errors=2)}
    r = compare_runs(base, other)
    assert r["correct"] == 6 and r["errors"] == 2
    short = {k: v for k, v in list(base.items())[:1]}
    assert compare_runs(base, short) == {"incomplete": True, "present": 1, "of": 2}


def test_format_comparison_lists_conditions_and_losers():
    base = _keyed(_rec("a", 3), _rec("b", 3))
    other = {k: dict(v) for k, v in base.items()}
    other[list(base)[0]]["tool_ok"] = 0
    text = format_comparison("before", base, [("after", other)])
    lines = text.splitlines()
    assert lines[0].startswith("condition") and "correct/6" in lines[0]
    assert any(ln.startswith("before") and " 6 " in ln for ln in lines)
    assert any(ln.startswith("after") and "a 3→0" in ln for ln in lines)
    assert "per tool, any condition differs from before:" in text
