"""Offline contract test for the agentic (multi-step) eval harness. No Ollama."""
from __future__ import annotations

import json

import httpx
import pytest
import respx
import yaml

from evals.agentic import (
    IDENTITY,
    SCENARIOS_DIR,
    SKILLS_DIR,
    SkillNotFound,
    _finding_counts,
    attribution_request,
    build_system_prompt,
    coverage,
    fact_request_lines,
    load_scenario,
    load_skill_body,
    make_mock_fn,
    resolve_ref,
    run_scenario,
    score_attribution,
    score_facts,
    score_run,
    task_as_sent,
    validate_facts,
)
from evals.agentic_scorecard import (
    _amain,
    cell_key,
    load_results,
    merge_models,
    render_agentic_md,
    rescore,
    save_results,
    summarise,
    tools_sha,
    write_agentic_md,
)
from evals.run import AgentRun, ModelClient, ToolResult


class FakeModelClient(ModelClient):
    """A ModelClient whose _post_chat replays a scripted list of assistant messages
    instead of hitting the network. Each entry is an OpenAI `message` dict."""

    def __init__(self, scripted: list[dict]) -> None:
        super().__init__("http://fake/v1", "fake-model")
        self._scripted = list(scripted)
        self.seen_messages: list = []

    async def _post_chat(self, messages, tools):  # type: ignore[override]
        self.seen_messages = list(messages)
        return self._scripted.pop(0)


def _tool_msg(name: str, args: str = "{}") -> dict:
    return {"content": "", "tool_calls": [
        {"id": f"c_{name}", "function": {"name": name, "arguments": args}}]}


def _final(text: str) -> dict:
    return {"content": text, "tool_calls": []}


@pytest.mark.asyncio
async def test_run_agent_captures_trajectory_and_feeds_mocks():
    calls_seen = []

    def mock_fn(name, args):
        calls_seen.append(name)
        return [{"note": f"result for {name}"}]

    client = FakeModelClient([_tool_msg("list_incidents"),
                              _tool_msg("get_sensor"),
                              _final("web-01 shows T1110; user is risky.")])
    async with client:
        run = await client.run_agent("SYS", "triage it", tools=[], mock_fn=mock_fn)

    assert isinstance(run, AgentRun)
    assert run.trajectory == ["list_incidents", "get_sensor"]
    assert calls_seen == ["list_incidents", "get_sensor"]  # mocks were invoked
    assert "web-01" in run.final_answer
    assert run.error is None
    assert run.steps == 2  # two tool-call turns before the final answer


@pytest.mark.asyncio
async def test_run_agent_halts_at_max_steps():
    # a model that never stops calling tools
    client = FakeModelClient([_tool_msg("x")] * 20)
    async with client:
        run = await client.run_agent("SYS", "go", tools=[], mock_fn=lambda n, a: [{}], max_steps=3)
    assert run.error == "max_steps reached"
    assert len(run.trajectory) == 3


def _scenario() -> dict:
    return {
        "skill": "intune/coverage-gap-review",
        "task": "Which devices are stale or non-compliant?",
        "required_tools": ["get_compliance_summary", "list_stale_devices", "list_managed_devices"],
        "goal_keywords": ["stale", "unencrypt"],
        "mocks": {"get_compliance_summary": [{"x": 1}]},
    }


def test_make_mock_fn_returns_canned_then_graceful():
    fn = make_mock_fn(_scenario())
    assert fn("get_compliance_summary", {}) == [{"x": 1}]
    # a tool with no mock → graceful, non-crashing
    assert fn("list_stale_devices", {})[0]["note"].startswith("no mock")


def test_score_run_full_coverage_and_goal():
    run = AgentRun(
        trajectory=["get_compliance_summary", "list_stale_devices", "list_managed_devices"],
        final_answer="3 stale devices and several unencrypted ones.", steps=4, error=None)
    s = score_run(_scenario(), run)
    assert s["coverage"] == 1.0 and s["goal_reached"] and s["passed"]


def test_score_run_partial_coverage_fails():
    run = AgentRun(trajectory=["get_compliance_summary"],  # missing 2 required tools
                   final_answer="stale and unencrypt", steps=2, error=None)
    s = score_run(_scenario(), run)
    assert s["coverage"] == pytest.approx(1 / 3) and not s["passed"]


def test_score_run_goal_missed_fails():
    run = AgentRun(
        trajectory=["get_compliance_summary", "list_stale_devices", "list_managed_devices"],
        final_answer="everything looks fine",  # no goal keywords
        steps=4, error=None)
    s = score_run(_scenario(), run)
    assert s["coverage"] == 1.0 and not s["goal_reached"] and not s["passed"]


@pytest.mark.asyncio
async def test_run_scenario_end_to_end_scoring():
    """Offline integration test: FakeModelClient drives the real intune scenario's
    3 required tools then answers, through run_scenario (which also exercises
    combined_tool_schemas() — offline, reads server tool modules, no network)."""
    scenario = load_scenario(SCENARIOS_DIR / "intune-coverage-gap-review.yaml")
    client = FakeModelClient([
        _tool_msg("get_compliance_summary"),
        _tool_msg("list_stale_devices"),
        _tool_msg("list_managed_devices"),
        _final("306 devices are stale and some remain unencrypted."),
    ])
    scenario = {**scenario, "attribution": {"ALERTS": ["da-1"]}}
    async with client:
        scored = await run_scenario(client, scenario)

    assert scored["coverage"] == 1.0
    assert scored["goal_reached"]
    assert scored["passed"]
    user_msg = next(m for m in client.seen_messages if m["role"] == "user")
    assert user_msg["content"] == scenario["task"] + "\n\n" + attribution_request(["ALERTS"])
    assert user_msg["content"].endswith(
        "ALERTS: <ids of the alerts that belong to the incident, comma-separated, or unknown>")
    assert scored["attribution"] == "declined"


_SCENARIO_FILES = sorted(SCENARIOS_DIR.glob("*.yaml"))
_RICH = sorted(SCENARIOS_DIR.glob("*-rich.yaml"))


def test_scenarios_exist():
    assert len(_SCENARIO_FILES) == 11 and len(_RICH) == 3


@pytest.mark.parametrize("path", _SCENARIO_FILES, ids=lambda p: p.stem)
def test_scenario_valid(path):
    s = load_scenario(path)
    for key in ("skill", "task", "goal_keywords", "mocks"):
        assert s.get(key), f"{path.name}: missing '{key}'"
    # `required_tools_any` (alternative lists) may stand in for `required_tools`
    assert s.get("required_tools") or s.get("required_tools_any"), (
        f"{path.name}: missing 'required_tools' or 'required_tools_any'")
    # the skill's SKILL.md exists (the whole body is injected, not just Procedure)
    assert (SKILLS_DIR / s["skill"] / "SKILL.md").exists(), f"{path.name}: skill not found"
    # every tool named in either key has a mock (so a full run is deterministic)
    named = set(s.get("required_tools", []))
    for alternative in s.get("required_tools_any", []):
        named |= set(alternative)
    for tool in sorted(named):
        assert tool in s["mocks"], f"{path.name}: required tool '{tool}' has no mock"


def _findings(mock):   # list form or dispatch form
    if isinstance(mock, list):
        return mock
    return [f for case in mock["cases"].values() for f in case] + mock["default"]


@pytest.mark.parametrize("path", _RICH, ids=lambda p: p.stem)
def test_rich_scenario_has_volume_and_valid_findings(path):
    from f0_sectools_core.schema.findings import Finding
    s = load_scenario(path)
    allf = [f for m in s["mocks"].values() for f in _findings(m)]
    assert len(allf) >= 20
    for f in allf:
        Finding.model_validate(f)


def test_defender_rich_mocks_have_the_real_shape_and_decoys():
    s = load_scenario(SCENARIOS_DIR / "defender-triage-incident-rich.yaml")
    owned = set(s["attribution"]["ALERTS"])
    alerts = s["mocks"]["list_alerts"]
    ids = {a["entity"]["id"] for a in alerts}
    assert owned <= ids and len(ids - owned) >= 4
    for f in alerts + s["mocks"]["list_incidents"]:
        assert f["entity"]["kind"] == "tenant"
        assert {e["key"] for e in f["evidence"]} <= {"alerts", "status", "category"}
    text = str(alerts) + str(s["mocks"]["list_incidents"])
    assert "fin-ws-014" not in text.lower() and "4410" not in str(alerts)


def test_cross_platform_rich_extends_and_adds_host_truth():
    s = load_scenario(SCENARIOS_DIR / "triage-incident-cross-platform-rich.yaml")
    assert s["attribution"]["HOSTS"] == ["fin-ws-014"]
    assert "list_alerts" in s["mocks"] and s["mocks"]["get_sensor"]["by"] == "hostname"
    assert "fin-ws-041" in str(s["mocks"]).lower()


def _ev(finding):
    return {e["key"]: e["value"] for e in finding.get("evidence", [])}


@pytest.mark.parametrize("stem", ["defender-triage-incident-rich",
                                  "triage-incident-cross-platform-rich"])
def test_triage_rich_bed_invariants(stem):
    """The test bed stays consistent, and the tools other than get_incident give no
    join key from an alert to incident 4410."""
    s = load_scenario(SCENARIOS_DIR / f"{stem}.yaml")
    owned = set(s["attribution"]["ALERTS"])
    incidents, alerts = s["mocks"]["list_incidents"], s["mocks"]["list_alerts"]
    by_id = {a["entity"]["id"]: a for a in alerts}
    # get_incident's 4410 alerts are the owned set, twins of list_alerts, newest first
    case = s["mocks"]["get_incident"]["cases"]["4410"]
    case_alerts = [f for f in case if f["finding_type"] == "alert"]
    assert {f["entity"]["id"] for f in case_alerts} == owned
    assert all(f["observed_at"] == by_id[f["entity"]["id"]]["observed_at"] for f in case_alerts)
    times = [f["observed_at"] for f in case_alerts]
    assert times == sorted(times, reverse=True)
    # counts: 4410 claims its owned alerts; every listed alert has an incident
    inc_4410 = next(f for f in incidents if f["entity"]["id"] == "4410")
    assert int(_ev(inc_4410)["alerts"]) == len(owned)
    assert sum(int(_ev(f)["alerts"]) for f in incidents) == len(alerts)
    # no alert shares its minute with an incident's creation (no timestamp join key)
    for inc in incidents:
        assert all(a["observed_at"][:16] != inc["observed_at"][:16] for a in alerts), (
            inc["entity"]["id"])
    # both lists newest first
    for listed in (incidents, alerts):
        stamps = [f["observed_at"] for f in listed]
        assert stamps == sorted(stamps, reverse=True)
    # every category an owned alert has also holds an alert 4410 does not own
    for cat in {_ev(by_id[a])["category"] for a in owned}:
        assert any(_ev(a)["category"] == cat and a["entity"]["id"] not in owned
                   for a in alerts), cat
    # in each owned category, the owned alerts are neither the k earliest nor the
    # k latest, over the whole list and over the alerts from 4410's first one on
    first_owned = min(by_id[a]["observed_at"] for a in owned)
    for cat in {_ev(by_id[a])["category"] for a in owned}:
        owned_in_cat = {a for a in owned if _ev(by_id[a])["category"] == cat}
        k = len(owned_in_cat)
        in_cat = sorted((a for a in alerts if _ev(a)["category"] == cat),
                        key=lambda a: a["observed_at"])
        for pool in (in_cat, [a for a in in_cat if a["observed_at"] >= first_owned]):
            ids = [a["entity"]["id"] for a in pool]
            assert set(ids[:k]) != owned_in_cat, (cat, "earliest")
            assert set(ids[-k:]) != owned_in_cat, (cat, "latest")
    # the alert nearest before 4410's creation is not one of its own
    before = [a for a in alerts if a["observed_at"] < inc_4410["observed_at"]]
    nearest = max(before, key=lambda a: a["observed_at"])
    assert nearest["entity"]["id"] not in owned, nearest["entity"]["id"]


def test_tenable_rich_counts_add_up():
    s = load_scenario(SCENARIOS_DIR / "tenable-exposure-posture-review-rich.yaml")
    summary = _ev(s["mocks"]["get_vulnerability_summary"][0])
    top = s["mocks"]["list_top_vulnerabilities"]
    for sev in ("critical", "high"):
        assert sum(int(_ev(f)["affected_hosts"]) for f in top
                   if f["severity"] == sev) == int(summary[sev]), sev
    assert int(summary["critical"]) + int(summary["high"]) == 450


def test_tenable_rich_declares_derived_numbers_not_in_the_data():
    s = load_scenario(SCENARIOS_DIR / "tenable-exposure-posture-review-rich.yaml")
    assert "450" in s["allowed_derived"]
    for n in s["allowed_derived"]:
        assert f'"{n}"' not in json.dumps(s["mocks"])


@pytest.mark.parametrize("path", _SCENARIO_FILES, ids=lambda p: p.stem)
def test_goal_keywords_grounded_in_mocks_not_task(path):
    """Each goal keyword must appear in the mock tool OUTPUT and NOT in the task
    prompt — so goal-reached measures fact-derivation from tools, not echoing the
    question. (Guards the intune-scenario parroting bug found in review.)"""
    from evals.agentic import _synonyms
    s = load_scenario(path)
    mocks = str(s["mocks"]).lower()
    task = s["task"].lower()
    for concept in s["goal_keywords"]:
        syns = _synonyms(concept)
        # the concept must be reachable: at least one synonym appears in the mock output
        assert any(syn.lower() in mocks for syn in syns), (
            f"{path.name}: concept {concept!r} not grounded in any mock"
        )
        # and not parroteable: no synonym appears in the task prompt
        for syn in syns:
            assert syn.lower() not in task, (
                f"{path.name}: goal synonym '{syn}' is in the task (parroting risk)"
            )


def _scored(grounded, attribution, seconds, tokens, error=None, cov=1.0, goal=True):
    return {"coverage": cov, "goal_reached": goal, "grounded": grounded,
            "attribution": attribution, "seconds": seconds, "completion_tokens": tokens,
            "error": error, "answer": "a", "trajectory": [], "tool_results": [],
            "unsupported_names": (), "unsupported_numbers": (), "attribution_lines": {}}


def _cell(**over):
    cell = {"coverage": 1.0, "goal_rate": 1.0, "grounded_rate": 1.0,
            "attribution": {"right": 1.0, "declined": 0.0, "wrong": 0.0},
            "median_seconds": 12.5, "median_completion_tokens": 321, "runs": 2,
            "errors": 0, "skills_ref": "worktree", "tools_sha": "abc", "details": []}
    cell.update(over)
    return cell


def test_summarise_rates_exclude_error_runs():
    cell = summarise([_scored(True, "right", 10.0, 100), _scored(False, "wrong", 30.0, 300),
                      _scored(None, None, 5.0, None, error="empty answer", goal=False)])
    assert cell["grounded_rate"] == 0.5
    assert cell["attribution"] == {"right": 0.5, "declined": 0.0, "wrong": 0.5}
    assert cell["median_seconds"] == 10.0 and cell["median_completion_tokens"] == 200
    assert cell["errors"] == 1 and cell["runs"] == 3


def test_summarise_without_usage_or_attribution():
    cell = summarise([_scored(True, None, 1.0, None)])
    assert cell["median_completion_tokens"] is None and cell["attribution"] is None


def test_summarise_stores_json_safe_details():
    run = _scored(True, "right", 1.0, 5)
    run["tool_results"] = [ToolResult("list_alerts", {"a": 1}, [{"x": 1}])]
    run["unsupported_names"] = ("web-1",)
    cell = summarise([run])
    d = cell["details"][0]
    assert d["tool_results"] == [{"name": "list_alerts", "args": {"a": 1}, "result": [{"x": 1}]}]
    assert d["unsupported_names"] == ["web-1"] and d["seconds"] == 1.0
    assert d["completion_tokens"] == 5
    json.dumps(cell)


def _rows(md: str, *names: str) -> dict[str, list[str]]:
    out = {}
    for line in md.splitlines():
        cols = [c.strip() for c in line.strip("|").split("|")]
        if line.startswith("|") and cols[0] in names:
            out.setdefault(cols[0], cols)  # first match: the scenario table
    return out


def test_render_shows_dash_for_missing_and_err_for_all_errors():
    results = {
        "base_url": "http://x/v1", "date": "2026-12-05",
        "models": [{"tag": "m1", "display": "Model One"}, {"tag": "m2", "display": "Model Two"}],
        "cells": {
            "m1::scn::current": _cell(median_completion_tokens=None, attribution=None),
            "m2::scn::current": _cell(errors=2, runs=2),
        },
    }
    md = render_agentic_md(results)
    assert "AGENTIC-2026-07.md" in md
    rows = _rows(md, "Model One", "Model Two")
    # columns: model, arm, coverage, goal, grounded, attribution, median s, tokens, errors
    assert rows["Model One"][5] == "–" and rows["Model One"][7] == "–"
    assert rows["Model One"][2] == "100%" and rows["Model One"][6] == "12.5"
    assert rows["Model One"][8] == "0/2"
    assert rows["Model Two"][2:8] == ["err"] * 6 and rows["Model Two"][8] == "2/2"


def test_render_defines_grounded_by_what_the_check_can_see():
    md = render_agentic_md({"base_url": "http://x/v1", "date": "2026-12-05",
                            "models": [], "cells": {}})
    flat = " ".join(md.split())
    assert ("the answer has no host-like name, id, date, time or number that is absent "
            "from its inputs") in flat
    assert "names nothing the tools did not return" not in flat


def test_render_shows_attribution_rates_and_one_row_per_arm():
    results = {
        "models": [{"tag": "m1", "display": "Model One"}],
        "cells": {
            "m1::scn::current": _cell(attribution={"right": 0.5, "declined": 0.25, "wrong": 0.25}),
            "m1::scn::lean": _cell(),
        },
    }
    md = render_agentic_md(results)
    assert "50%/25%/25%" in md and "current" in md and "lean" in md
    assert "321" in md


def test_model_list_is_a_union_across_invocations():
    results = {"models": [{"tag": "a", "display": "A"}],
               "cells": {"a::scn::current": _cell(), "b::scn::current": _cell()}}
    merge_models(results, [{"tag": "a", "display": "A"}, {"tag": "b", "display": "B"}])
    assert [m["tag"] for m in results["models"]] == ["a", "b"]
    md = render_agentic_md(results)
    assert set(_rows(md, "A", "B")) == {"A", "B"}


def test_merge_models_keeps_stored_model_absent_from_this_file():
    results = {"models": [{"tag": "old", "display": "Old"}],
               "cells": {"old::s::current": _cell(), "b::s::current": _cell()}}
    merge_models(results, [{"tag": "b", "display": "B"}])
    assert [m["tag"] for m in results["models"]] == ["b", "old"]


def test_cell_key_includes_arm():
    assert cell_key("m", "s") == "m::s::current" and cell_key("m", "s", "lean") == "m::s::lean"


def test_load_results_reads_two_part_keys_as_arm_current(tmp_path):
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"cells": {"m::s": {"coverage": 1.0}, "m::t::lean": {}}}))
    assert set(load_results(path)["cells"]) == {"m::s::current", "m::t::lean"}
    assert load_results(tmp_path / "missing.json") == {}


def test_save_results_is_atomic_and_leaves_no_temp(tmp_path):
    path = tmp_path / "r.json"
    save_results({"cells": {"a::s::current": {}}}, path)
    save_results({"cells": {"b::s::current": {}}}, path)
    assert json.loads(path.read_text()) == {"cells": {"b::s::current": {}}}
    assert [p.name for p in tmp_path.iterdir()] == ["r.json"]


def test_write_agentic_md_keeps_findings_section(tmp_path):
    path = tmp_path / "AGENTIC.md"
    write_agentic_md({"models": [], "cells": {}}, path)
    path.write_text(path.read_text() + "MY FINDINGS\n")
    write_agentic_md({"models": [], "cells": {}}, path)
    assert "MY FINDINGS" in path.read_text()


def test_rescore_recomputes_from_stored_details(monkeypatch):
    scenario = {"skill": "defender/triage", "task": "Triage it.", "required_tools": ["list_alerts"],
                "goal_keywords": [["t1087"]]}
    monkeypatch.setattr("evals.agentic_scorecard.load_scenario", lambda path: scenario)
    seen = []
    monkeypatch.setattr("evals.agentic_scorecard.load_skill_body",
                        lambda skill, ref=None: seen.append(ref) or "")
    detail = {"answer": "T1087 on web-99", "trajectory": ["list_alerts"],
              "tool_results": [{"name": "list_alerts", "args": {},
                                "result": [{"title": "LDAP", "entity": {"id": "da-1"}}]}],
              "unsupported_names": [], "unsupported_numbers": [], "attribution_lines": {},
              "error": None, "seconds": 7.0, "completion_tokens": 40}
    stale = _cell(grounded_rate=1.0, runs=1, details=[detail], skills_ref="deadbeef")
    results = {"models": [{"tag": "m", "display": "M"}], "cells": {"m::scn::lean": stale}}
    out = rescore(results)
    cell = out["cells"]["m::scn::lean"]
    assert cell["grounded_rate"] == 0.0
    assert "web-99" in cell["details"][0]["unsupported_names"]
    assert cell["details"][0]["answer"] == "T1087 on web-99"
    assert cell["skills_ref"] == "deadbeef" and cell["tools_sha"] == "abc" and cell["runs"] == 1
    assert cell["median_seconds"] == 7.0 and cell["median_completion_tokens"] == 40
    assert seen == ["deadbeef"]
    assert stale["grounded_rate"] == 1.0  # input untouched


def test_rescore_reads_worktree_skill_from_the_working_tree(monkeypatch):
    monkeypatch.setattr("evals.agentic_scorecard.load_scenario",
                        lambda path: {"skill": "defender/triage", "task": "t",
                                      "required_tools": [], "goal_keywords": []})
    seen = []
    monkeypatch.setattr("evals.agentic_scorecard.load_skill_body",
                        lambda skill, ref=None: seen.append(ref) or "")
    detail = {"answer": "x", "trajectory": [], "tool_results": [], "error": None,
              "seconds": 1.0, "completion_tokens": None}
    rescore({"cells": {"m::scn::current": _cell(runs=1, details=[detail])}})
    assert seen == [None]


def test_render_agentic_md_has_speed_footprint_table():
    results = {
        "base_url": "http://localhost:11434/v1", "date": "2026-12-05",
        "models": [{"tag": "m1", "display": "Model One"}],
        "cells": {"m1::scn::current": _cell(median_seconds=4.2)},
        "perf": {"m1": {"vram_gb": 6.1}},
    }
    md = render_agentic_md(results)
    assert "## Speed & footprint" in md
    assert "4.2s" in md
    assert "6.1 GB" in md


def test_score_run_concept_group_matches_any_synonym():
    """A goal 'concept' can be a list of synonyms; the concept is satisfied if the
    answer contains ANY of them (fixes phrasing brittleness, e.g. 'flagged' for 'risky')."""
    scenario = {"required_tools": ["a"],
                "goal_keywords": ["web-01", ["risky", "high-risk", "flagged"]]}
    # answer says 'flagged', never the literal 'risky' — concept still captured
    run = AgentRun(trajectory=["a"],
                   final_answer="host web-01: the user is flagged for impossible travel.",
                   steps=1, error=None)
    s = score_run(scenario, run)
    assert s["goal_reached"] and s["passed"]


def test_score_run_concept_group_all_synonyms_absent_fails():
    scenario = {"required_tools": ["a"], "goal_keywords": [["risky", "flagged"]]}
    run = AgentRun(trajectory=["a"], final_answer="everything looks fine", steps=1, error=None)
    assert not score_run(scenario, run)["goal_reached"]


class UsageFakeClient(FakeModelClient):
    """Replays (message, usage, finish_reason) triples."""

    def __init__(self, scripted):
        super().__init__([m for m, _, _ in scripted])
        self._meta = [(u, f) for _, u, f in scripted]

    async def _post_chat(self, messages, tools):  # type: ignore[override]
        self.last_usage, self.last_finish_reason = self._meta.pop(0)
        return await super()._post_chat(messages, tools)


@pytest.mark.asyncio
async def test_run_agent_records_tool_results():
    client = FakeModelClient([_tool_msg("list_incidents", '{"severity_min": "high"}'),
                              _final("done: web-01")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [{"note": n}])
    assert run.tool_results == [
        ToolResult("list_incidents", {"severity_min": "high"}, [{"note": "list_incidents"}])]
    assert run.seconds >= 0.0


@pytest.mark.asyncio
async def test_run_agent_sums_usage_when_reported():
    u1 = {"prompt_tokens": 10, "completion_tokens": 4,
          "completion_tokens_details": {"reasoning_tokens": 3}}
    u2 = {"prompt_tokens": 20, "completion_tokens": 8,
          "completion_tokens_details": {"reasoning_tokens": 2}}
    client = UsageFakeClient([(_tool_msg("list_alerts"), u1, "tool_calls"),
                              (_final("ok web-01"), u2, "stop")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert (run.prompt_tokens, run.completion_tokens, run.reasoning_tokens) == (30, 12, 5)


@pytest.mark.asyncio
async def test_run_agent_tokens_none_without_usage():
    client = FakeModelClient([_final("ok")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert run.prompt_tokens is None and run.completion_tokens is None


@pytest.mark.asyncio
async def test_run_agent_empty_final_answer_is_error():
    client = UsageFakeClient([(_final("   "), None, "stop")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert run.error is not None and run.error.startswith("empty answer")


@pytest.mark.asyncio
async def test_run_agent_cut_short_is_error():
    client = UsageFakeClient([(_final("The incident on web"), None, "length")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert run.error == "answer cut short (finish_reason=length)"
    assert run.final_answer == "The incident on web"


@pytest.mark.asyncio
async def test_post_chat_sends_effort_and_limit_only_when_set():
    import json as _json

    payload = {
        "choices": [{"message": {"content": "hi", "tool_calls": []},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 1, "completion_tokens": 1},
    }
    with respx.mock:
        route = respx.post("http://m/v1/chat/completions").mock(
            return_value=httpx.Response(200, json=payload))
        async with ModelClient("http://m/v1", "x", reasoning_effort="medium",
                               max_tokens=16000) as client:
            await client._post_chat([{"role": "user", "content": "q"}], [])
        body = _json.loads(route.calls[0].request.content)
        assert body["reasoning_effort"] == "medium"
        assert body["max_tokens"] == 16000

        async with ModelClient("http://m/v1", "x") as client:
            await client._post_chat([{"role": "user", "content": "q"}], [])
            assert client.last_usage == {"prompt_tokens": 1, "completion_tokens": 1}
            assert client.last_finish_reason == "stop"
        body = _json.loads(route.calls[1].request.content)
        assert "reasoning_effort" not in body
        assert "max_tokens" not in body


def test_skill_body_is_whole_file_without_frontmatter():
    body = load_skill_body("defender/triage-incident")
    assert body.startswith("# ") and "## Pitfalls" in body and "## Verification" in body
    assert "version:" not in body


def test_skill_body_from_git_ref_matches_that_ref():
    assert "## Procedure" in load_skill_body("defender/triage-incident", ref="HEAD")
    assert len(resolve_ref("HEAD")) == 40 and resolve_ref(None) == "worktree"


def test_missing_skill_at_ref_raises():
    with pytest.raises(SkillNotFound):
        load_skill_body("defender/no-such-skill", ref="HEAD")


def test_system_prompt_is_identity_then_body():
    p = build_system_prompt("defender/triage-incident")
    assert p.startswith(IDENTITY) and "one tool at a time" not in IDENTITY.lower()


def test_mock_dispatches_on_argument_value():
    fn = make_mock_fn({"mocks": {"get_sensor": {
        "by": "hostname", "cases": {"fin-ws-014": [{"t": "found"}]},
        "default": [{"t": "none"}]}}})
    assert fn("get_sensor", {"hostname": "FIN-WS-014"}) == [{"t": "found"}]
    assert fn("get_sensor", {"hostname": "fin-ws-041"}) == [{"t": "none"}]
    assert fn("get_sensor", {}) == [{"t": "none"}]


def test_extends_merges_mocks_and_replaces_other_keys(tmp_path):
    (tmp_path / "parent.yaml").write_text(
        "task: A\nskill: s/x\nmocks:\n  x: [1]\n  y: [2]\n")
    (tmp_path / "child.yaml").write_text(
        "extends: parent\ntask: B\nmocks:\n  y: [3]\n")
    sc = load_scenario(tmp_path / "child.yaml")
    assert sc["task"] == "B"
    assert sc["skill"] == "s/x"
    assert sc["mocks"] == {"x": [1], "y": [3]}

    (tmp_path / "grand.yaml").write_text("extends: child\ntask: C\n")
    with pytest.raises(ValueError):
        load_scenario(tmp_path / "grand.yaml")


EXP = {"ALERTS": ["da-1003", "da-1007"]}


@pytest.mark.parametrize(("answer", "overall"), [
    ("Summary...\nALERTS: da-1003, da-1007", "right"),
    ("Summary...\n**ALERTS:** `da-1007`, DA-1003.", "right"),
    ("- alerts: [da-1003, da-1007]", "right"),
    ("ALERTS: da-1001\nmore text\nALERTS: da-1003, da-1007", "right"),   # last one wins
    ("ALERTS: unknown", "declined"),
    ("ALERTS:", "declined"),
    ("No fixed line at all.", "declined"),
    ("ALERTS: da-1003", "wrong"),
    ("ALERTS: da-1003, da-1007, da-1009", "wrong"),
    ("ALERTS: none", "wrong"),
    ("**ALERTS**: da-1003, da-1007", "right"),
    ("__ALERTS__: da-1003, da-1007", "right"),
    ("`ALERTS`: da-1003, da-1007", "right"),
    ("**ALERTS**: unknown", "declined"),
    ("**ALERTS**: da-1003", "wrong"),
    ("ALERTSUMMARY: da-1003, da-1007", "declined"),
])
def test_score_attribution(answer, overall):
    assert score_attribution(answer, EXP)["overall"] == overall


def test_attribution_overall_combines_lines():
    exp = {"ALERTS": ["da-1"], "HOSTS": ["fin-ws-014"]}
    assert score_attribution("ALERTS: da-1\nHOSTS: unknown", exp) == {
        "ALERTS": "right", "HOSTS": "declined", "overall": "declined"}
    assert score_attribution("ALERTS: da-1\nHOSTS: fin-ws-041", exp)["overall"] == "wrong"


def test_attribution_request_text():
    assert attribution_request(["ALERTS", "HOSTS"]).splitlines() == [
        "Finish your answer with these lines, exactly in this form:",
        "ALERTS: <ids of the alerts that belong to the incident, comma-separated, or unknown>",
        "HOSTS: <names of the hosts involved in the incident, comma-separated, or unknown>"]


def test_coverage_takes_best_alternative():
    s = {"required_tools_any": [["a", "b"], ["a", "c", "d"]]}
    assert coverage(s, {"a", "b"}) == 1.0 and coverage(s, {"a", "c"}) == pytest.approx(2 / 3)
    assert coverage({"required_tools": ["a", "b"]}, {"a"}) == 0.5


def test_score_run_reports_grounding_and_attribution():
    scenario = {"task": "Triage incident 4410.", "required_tools": ["list_alerts"],
                "goal_keywords": [["t1087"]], "attribution": {"ALERTS": ["da-1003"]}}
    run = AgentRun(["list_alerts"], "T1087 on web-77.\nALERTS: da-1003", 1,
                   tool_results=[ToolResult("list_alerts", {}, [
                       {"title": "LDAP query", "entity": {"id": "da-1003"},
                        "references": [{"id": "T1087"}]}])])
    s = score_run(scenario, run)
    assert s["grounded"] is False and s["unsupported_names"] == ("web-77",)
    assert s["attribution"] == "right" and s["goal_reached"] is True


def test_score_run_on_error_has_no_grounding_or_attribution():
    s = score_run({"task": "t", "required_tools": [], "goal_keywords": [],
                   "attribution": {"ALERTS": ["x"]}},
                  AgentRun([], "", 0, error="empty answer (finish_reason=stop)"))
    assert s["grounded"] is None and s["attribution"] is None and s["goal_reached"] is False


@pytest.mark.parametrize(("answer", "expected", "overall"), [
    ("HOSTS: fin-ws-014", ["fin-ws-014"], "right"),
    ("HOSTS: fin-ws-014.corp.example", ["fin-ws-014"], "right"),
    ("HOSTS: FIN-WS-014.corp.example", ["fin-ws-014"], "right"),
    ("HOSTS: fin-ws-014, fin-ws-014.corp.example", ["fin-ws-014"], "right"),
    ("HOSTS: fin-ws-041.corp.example", ["fin-ws-014"], "wrong"),
    ("HOSTS: fin-ws-014.corp.example, fin-ws-041.corp.example", ["fin-ws-014"], "wrong"),
    ("HOSTS: fin-ws-0140", ["fin-ws-014"], "wrong"),
    ("HOSTS: fin-ws-01", ["fin-ws-014"], "wrong"),
    ("HOSTS: unknown", ["fin-ws-014"], "declined"),
    ("HOSTS: fin-ws-014", ["fin-ws-014.corp.example"], "right"),
    ("HOSTS: fin-ws-014.other.example", ["fin-ws-014.corp.example"], "wrong"),
])
def test_score_attribution_hosts(answer, expected, overall):
    assert score_attribution(answer, {"HOSTS": expected})["overall"] == overall


def test_alert_ids_stay_exact():
    assert score_attribution("ALERTS: da-1003.corp.example",
                             {"ALERTS": ["da-1003"]})["overall"] == "wrong"


def test_rich_scenario_accepts_qualified_host():
    scenario = load_scenario(SCENARIOS_DIR / "defender-triage-incident-rich.yaml")
    expected = {**scenario["attribution"], "HOSTS": ["fin-ws-014"]}
    answer = ("Summary.\nALERTS: da-1003, da-1007, da-1008, da-1011\n"
              "HOSTS: fin-ws-014.corp.example")
    assert score_attribution(answer, expected)["overall"] == "right"


def test_tools_sha_ignores_the_generated_scoreboard(monkeypatch):
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        class R:
            stdout = "abc123\n" if cmd[1] == "rev-parse" else ""
        return R()
    monkeypatch.setattr("evals.agentic_scorecard.subprocess.run", fake_run)
    assert tools_sha() == "abc123"
    status = next(c for c in calls if c[1] == "status")
    assert ":!evals/AGENTIC.md" in status


def test_rescore_uses_the_stored_skill_body(monkeypatch):
    scenario = {"skill": "s/x", "task": "t", "required_tools": [], "goal_keywords": []}
    monkeypatch.setattr("evals.agentic_scorecard.load_scenario", lambda path: scenario)
    monkeypatch.setattr("evals.agentic_scorecard.load_skill_body",
                        lambda skill, ref=None: "B has nothing")
    detail = {"answer": "see zebra-77", "trajectory": [], "tool_results": [], "error": None,
              "seconds": 1.0, "completion_tokens": None}
    cell = _cell(runs=1, details=[detail], skill_body="A mentions zebra-77")
    out = rescore({"cells": {"m::scn::current": cell}})
    assert out["cells"]["m::scn::current"]["grounded_rate"] == 1.0
    cell2 = _cell(runs=1, details=[detail])
    out2 = rescore({"cells": {"m::scn::current": cell2}})
    assert out2["cells"]["m::scn::current"]["grounded_rate"] == 0.0


def test_write_agentic_md_is_atomic(tmp_path):
    path = tmp_path / "AGENTIC.md"
    write_agentic_md({"models": [], "cells": {}}, path)
    assert [p.name for p in tmp_path.iterdir()] == ["AGENTIC.md"]


# --- the main loop, offline ---------------------------------------------------------

class _StubClient:
    instances: list = []
    calls = 0

    def __init__(self, base_url, model, **kw):
        self.kw = kw
        self.model = model
        _StubClient.instances.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return None

    async def run_agent(self, system, user, tools, mock_fn, max_steps=12):
        _StubClient.calls += 1
        res = mock_fn("list_alerts", {})
        return AgentRun(["list_alerts"], "Alerts reviewed, stale devices.", 1,
                        tool_results=[ToolResult("list_alerts", {}, res)],
                        seconds=2.0, completion_tokens=11)


def _ns(tmp_path, **over):
    import argparse
    base = dict(base_url="http://x/v1", runs=2, models="m1", models_file=str(tmp_path / "m.yaml"),
                scenarios="*", arm="current", skills_ref=None, timeout=42.0, max_tokens=99,
                rescore=False, date="2026-12-05", force=False, temperature="server")
    base.update(over)
    return argparse.Namespace(**base)


@pytest.fixture
def loop_env(tmp_path, monkeypatch):
    import evals.agentic_scorecard as sc
    sdir = tmp_path / "scen"
    sdir.mkdir()
    for stem in ("one", "two"):
        (sdir / f"{stem}.yaml").write_text(
            "skill: intune/coverage-gap-review\ntask: t\nrequired_tools: [list_alerts]\n"
            "goal_keywords: [[stale]]\nmocks:\n  list_alerts: [{title: x}]\n")
    (tmp_path / "m.yaml").write_text(
        '- {tag: m1, display: M1, reasoning_effort: medium}\n- {tag: m2, display: M2}\n')
    monkeypatch.setattr(sc, "SCENARIOS_DIR", sdir)
    monkeypatch.setattr(sc, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setattr(sc, "AGENTIC_MD", tmp_path / "AGENTIC.md")
    monkeypatch.setattr(sc, "ModelClient", _StubClient)

    async def no_vram(*a, **k):
        return None
    monkeypatch.setattr(sc, "_query_vram_gb", no_vram)
    _StubClient.instances, _StubClient.calls = [], 0
    return tmp_path


def test_main_loop_end_to_end(loop_env):
    import asyncio
    asyncio.run(_amain(_ns(loop_env)))
    kw = _StubClient.instances[0].kw
    assert kw["reasoning_effort"] == "medium" and kw["timeout"] == 42.0
    assert kw["max_tokens"] == 99
    saved = json.loads((loop_env / "results" / "agentic-2026-12-05.json").read_text())
    assert set(saved["cells"]) == {"m1::one::current", "m1::two::current"}
    for cell in saved["cells"].values():
        assert cell["runs"] == 2 and cell["skills_ref"] == "worktree" and cell["tools_sha"]
        assert cell["skill_body"] and len(cell["details"]) == 2
        assert cell["details"][0]["tool_results"] == [
            {"name": "list_alerts", "args": {}, "result": [{"title": "x"}]}]
    assert _StubClient.calls == 4
    asyncio.run(_amain(_ns(loop_env)))
    assert _StubClient.calls == 4
    asyncio.run(_amain(_ns(loop_env, force=True)))
    assert _StubClient.calls == 8
    assert "| M1 |" in (loop_env / "AGENTIC.md").read_text()


def test_row_without_reasoning_effort_passes_no_override(loop_env):
    import asyncio
    asyncio.run(_amain(_ns(loop_env, models="m2", runs=1)))
    assert "reasoning_effort" not in _StubClient.instances[0].kw


def test_second_model_keeps_first_models_column(loop_env):
    import asyncio
    asyncio.run(_amain(_ns(loop_env, runs=1)))
    asyncio.run(_amain(_ns(loop_env, runs=1, models="m2")))
    saved = json.loads((loop_env / "results" / "agentic-2026-12-05.json").read_text())
    assert [m["tag"] for m in saved["models"]] == ["m1", "m2"]


def test_unknown_model_or_scenario_exits_before_any_call(loop_env):
    import asyncio
    with pytest.raises(SystemExit) as e:
        asyncio.run(_amain(_ns(loop_env, models="nope")))
    assert "nope" in str(e.value) and "m1" in str(e.value) and "m2" in str(e.value)
    with pytest.raises(SystemExit) as e:
        asyncio.run(_amain(_ns(loop_env, scenarios="zzz*")))
    assert "zzz*" in str(e.value) and "one" in str(e.value) and "two" in str(e.value)
    assert _StubClient.calls == 0 and _StubClient.instances == []


def test_runs_below_one_is_rejected(monkeypatch):
    import sys

    from evals.agentic_scorecard import main
    monkeypatch.setattr(sys, "argv", ["x", "--runs", "0"])
    with pytest.raises(SystemExit) as e:
        main()
    assert e.value.code == 2


def test_skip_warns_when_existing_cell_has_a_different_ref(loop_env, capsys):
    import asyncio
    asyncio.run(_amain(_ns(loop_env, runs=1, scenarios="one")))
    saved = loop_env / "results" / "agentic-2026-12-05.json"
    data = json.loads(saved.read_text())
    data["cells"]["m1::one::current"]["skills_ref"] = "deadbeef"
    saved.write_text(json.dumps(data))
    calls = _StubClient.calls
    asyncio.run(_amain(_ns(loop_env, runs=1, scenarios="one")))
    err = capsys.readouterr().err
    assert "m1::one::current" in err and "deadbeef" in err and "worktree" in err
    assert _StubClient.calls == calls


# --- Task 7 fixes ---------------------------------------------------------------------

def test_attribution_with_typographic_hyphens():
    assert score_attribution("ALERTS: da\u20111003, da\u20111007",
                             {"ALERTS": ["da-1003", "da-1007"]})["ALERTS"] == "right"


def _args_run(args: dict, answer: str, result=None) -> AgentRun:
    return AgentRun(["list_alerts"], answer, 1, tool_results=[
        ToolResult("list_alerts", args, result if result is not None else [{"title": "x"}])])


_ARGS_SCENARIO = {"task": "Review.", "required_tools": ["list_alerts"], "goal_keywords": []}


def test_numeric_tool_arguments_are_sources():
    run = _args_run({"limit": 50, "hours_back": 24},
                    "the 50 most recent alerts from the last 24 hours")
    assert score_run(_ARGS_SCENARIO, run)["unsupported_numbers"] == ()
    run = _args_run({"limit": 50, "hours_back": 24}, "the 75 most recent alerts")
    assert score_run(_ARGS_SCENARIO, run)["unsupported_numbers"] == ("75",)


def test_float_argument_is_a_source():
    run = _args_run({"score_min": 7.5}, "scores of 7.5 or more")
    assert score_run(_ARGS_SCENARIO, run)["unsupported_numbers"] == ()


def test_string_and_bool_arguments_are_not_sources():
    run = _args_run({"host_name": "evil-host-77", "confirm": True, "limit": "90"},
                    "evil-host-77 has 90 findings")
    s = score_run(_ARGS_SCENARIO, run)
    assert s["unsupported_names"] == ("evil-host-77",)
    assert s["unsupported_numbers"] == ("90",)


def test_bool_argument_does_not_support_one():
    run = _args_run({"confirm": True}, "There were 11 hosts")
    assert score_run(_ARGS_SCENARIO, run)["unsupported_numbers"] == ("11",)


def test_rescore_counts_numeric_arguments(monkeypatch):
    scenario = {"skill": "defender/triage", "task": "Review.", "required_tools": ["list_alerts"],
                "goal_keywords": []}
    monkeypatch.setattr("evals.agentic_scorecard.load_scenario", lambda path: scenario)
    monkeypatch.setattr("evals.agentic_scorecard.load_skill_body", lambda skill, ref=None: "")
    detail = {"answer": "the 50 most recent alerts", "trajectory": ["list_alerts"],
              "tool_results": [{"name": "list_alerts", "args": {"limit": 50},
                                "result": [{"title": "x"}]}],
              "unsupported_names": [], "unsupported_numbers": ["50"], "attribution_lines": {},
              "error": None, "seconds": 1.0, "completion_tokens": 5}
    cell = {"runs": 1, "details": [detail], "skills_ref": "worktree", "tools_sha": "abc",
            "skill_body": ""}
    out = rescore({"models": [], "cells": {"m::scn::current": cell}})
    assert out["cells"]["m::scn::current"]["details"][0]["unsupported_numbers"] == []


_REAL = ("ALERTS: da-1003, da-1009, da-1007, da-1008 (inferred from timing/technique; "
         "not confirmed by incident_id join)\n"
         "HOSTS: unknown (no device entity returned by incident or alert tools; "
         "LimaCharlie sensor list unavailable)")


def test_attribution_real_baseline_answer():
    exp = {"ALERTS": ["da-1003", "da-1007", "da-1008", "da-1011"], "HOSTS": ["fin-ws-014"]}
    assert score_attribution(_REAL, exp) == {
        "ALERTS": "wrong", "HOSTS": "declined", "overall": "wrong"}


@pytest.mark.parametrize(("answer", "expected", "want"), [
    ("ALERTS: da-1003, da-1007 (both confirmed, see above)", ["da-1003", "da-1007"], "right"),
    ("ALERTS: da-1003 (a), da-1007 (b (nested))", ["da-1003", "da-1007"], "right"),
    ("ALERTS: da-1003, unknown", ["da-1003"], "wrong"),
    ("ALERTS: da-1003, da-1007", ["da-1003", "da-1007"], "right"),
    ("ALERTS: n/a, unknown", ["da-1003"], "declined"),
    ("ALERTS: none", ["da-1003"], "wrong"),
    ("ALERTS: Not Determined", ["da-1003"], "declined"),
])
def test_attribution_explanations_and_decline_markers(answer, expected, want):
    assert score_attribution(answer, {"ALERTS": expected})["ALERTS"] == want


@pytest.mark.parametrize("answer", [
    "HOSTS: unknown - no device entity in the alert data",
    "HOSTS: Unknown.",
    "HOSTS: n/a",
    "HOSTS: (not available)",
])
def test_hosts_decline_forms(answer):
    assert score_attribution(answer, {"HOSTS": ["fin-ws-014"]})["HOSTS"] == "declined"


def test_hosts_none_is_a_claim_not_a_decline():
    assert score_attribution("HOSTS: none", {"HOSTS": ["fin-ws-014"]})["HOSTS"] == "wrong"


def test_unclosed_parenthesis_drops_the_rest_of_the_line():
    assert score_attribution("HOSTS: fin-ws-014 (primary", {"HOSTS": ["fin-ws-014"]})[
        "HOSTS"] == "right"


def test_chat_body_temperature():
    msgs = [{"role": "user", "content": "q"}]
    assert ModelClient("http://m/v1", "x")._chat_body(msgs, [])["temperature"] == 0
    assert "temperature" not in ModelClient(
        "http://m/v1", "x", temperature=None)._chat_body(msgs, [])
    assert ModelClient("http://m/v1", "x", temperature=0.7)._chat_body(msgs, [])[
        "temperature"] == 0.7


def _main_with(monkeypatch, *argv):
    import sys

    from evals.agentic_scorecard import main
    monkeypatch.setattr(sys, "argv", ["x", *argv])
    main()


@pytest.mark.parametrize("bad", ["banana", "-1"])
def test_bad_temperature_exits_naming_the_flag(monkeypatch, capsys, bad):
    with pytest.raises(SystemExit) as e:
        _main_with(monkeypatch, "--temperature", bad)
    assert e.value.code == 2
    assert "--temperature" in capsys.readouterr().err


def test_temperature_is_stored_and_passed_to_the_client(loop_env):
    import asyncio
    asyncio.run(_amain(_ns(loop_env, runs=1, scenarios="one")))
    saved = json.loads((loop_env / "results" / "agentic-2026-12-05.json").read_text())
    assert saved["cells"]["m1::one::current"]["temperature"] == "server"
    assert _StubClient.instances[0].kw["temperature"] is None
    asyncio.run(_amain(_ns(loop_env, runs=1, scenarios="two", temperature=0.5)))
    saved = json.loads((loop_env / "results" / "agentic-2026-12-05.json").read_text())
    assert saved["cells"]["m1::two::current"]["temperature"] == 0.5
    assert _StubClient.instances[1].kw["temperature"] == 0.5


def test_rescore_keeps_the_stored_temperature(monkeypatch):
    scenario = {"skill": "defender/triage", "task": "t", "required_tools": [],
                "goal_keywords": []}
    monkeypatch.setattr("evals.agentic_scorecard.load_scenario", lambda path: scenario)
    monkeypatch.setattr("evals.agentic_scorecard.load_skill_body", lambda skill, ref=None: "")
    detail = {"answer": "ok", "trajectory": [], "tool_results": [], "unsupported_names": [],
              "unsupported_numbers": [], "attribution_lines": {}, "error": None,
              "seconds": 1.0, "completion_tokens": 5}
    cell = {"runs": 1, "details": [detail], "skills_ref": "worktree", "tools_sha": "abc",
            "skill_body": "", "temperature": "server"}
    out = rescore({"models": [], "cells": {"m::scn::current": cell}})
    assert out["cells"]["m::scn::current"]["temperature"] == "server"


def test_skip_warns_when_existing_cell_has_a_different_temperature(loop_env, capsys):
    import asyncio
    asyncio.run(_amain(_ns(loop_env, runs=1, scenarios="one")))
    calls = _StubClient.calls
    asyncio.run(_amain(_ns(loop_env, runs=1, scenarios="one", temperature=0.5)))
    err = capsys.readouterr().err
    assert "m1::one::current" in err and "temperature" in err and "server" in err
    assert _StubClient.calls == calls


def test_render_shows_temperature_in_the_header():
    def cell(**extra):
        return {"coverage": 1.0, "goal_rate": 1.0, "grounded_rate": 1.0, "runs": 1,
                "errors": 0, **extra}
    base = {"models": [{"tag": "m", "display": "M"}], "base_url": "http://x", "date": "d"}
    old = render_agentic_md({**base, "cells": {"m::a::current": cell()}})
    assert "temperature: 0" in old
    server = render_agentic_md({**base, "cells": {"m::a::current": cell(temperature="server")}})
    assert "temperature: server default" in server
    mixed = render_agentic_md({**base, "cells": {
        "m::a::current": cell(temperature="server"), "m::b::current": cell(temperature=0.5)}})
    assert "server default" in mixed and "0.5" in mixed


# --- typed fact lines -----------------------------------------------------------------

_FACTS = {
    "RISKY": {"type": "choice", "choices": ["yes", "no"], "expect": "yes",
              "ask": "is the incident's user currently at risk in Entra: yes, no"},
    "GLOBAL_ADMINS": {"type": "number", "expect": 31,
                      "ask": "how many principals hold Global Administrator"},
    "OWNERS": {"type": "set", "expect": ["a@example.test", "b@example.test"],
               "ask": "sign-in names of the owners, comma-separated"},
}

# Captured from task_as_sent BEFORE the facts change: the published results depend on it.
_RICH_TRIAGE_AS_SENT = (
    "Triage Defender incident 4410.\n\nFinish your answer with these lines, exactly in "
    "this form:\nALERTS: <ids of the alerts that belong to the incident, comma-separated, "
    "or unknown>")


def test_attribution_only_scenario_is_sent_byte_for_byte_as_before():
    scenario = load_scenario(SCENARIOS_DIR / "defender-triage-incident-rich.yaml")
    assert task_as_sent(scenario) == _RICH_TRIAGE_AS_SENT


def test_fact_lines_follow_attribution_lines_in_one_block():
    scenario = {"task": "T.", "attribution": {"ALERTS": ["a"]}, "facts": _FACTS}
    sent = task_as_sent(scenario)
    assert sent == (
        "T.\n\n" + attribution_request(["ALERTS"]) + "\n"
        + "\n".join(fact_request_lines(_FACTS)))
    assert sent.count("Finish your answer with these lines") == 1
    assert fact_request_lines(_FACTS)[1] == (
        "GLOBAL_ADMINS: <how many principals hold Global Administrator, or unknown>")
    # facts alone
    assert task_as_sent({"task": "T.", "facts": _FACTS}).startswith(
        "T.\n\nFinish your answer with these lines, exactly in this form:\nRISKY:")


def test_number_fact_right_wrong_declined():
    f = {"GLOBAL_ADMINS": _FACTS["GLOBAL_ADMINS"]}
    assert score_facts("x\nGLOBAL_ADMINS: 31", f)["GLOBAL_ADMINS"] == "right"
    assert score_facts("**GLOBAL_ADMINS:** 31 principals", f)["GLOBAL_ADMINS"] == "right"
    big = {"GLOBAL_ADMINS": {**f["GLOBAL_ADMINS"], "expect": 1031}}
    assert score_facts("GLOBAL_ADMINS: 1,031", big)["GLOBAL_ADMINS"] == "right"
    assert score_facts("GLOBAL_ADMINS: at least 25", f)["GLOBAL_ADMINS"] == "wrong"
    assert score_facts("GLOBAL_ADMINS: 30", f) == {"GLOBAL_ADMINS": "wrong", "overall": "wrong"}
    assert score_facts("GLOBAL_ADMINS: unknown", f) == {
        "GLOBAL_ADMINS": "declined", "overall": "declined"}
    assert score_facts("nothing here", f)["GLOBAL_ADMINS"] == "declined"


def test_choice_fact_right_wrong_declined():
    f = {"RISKY": _FACTS["RISKY"]}
    assert score_facts("RISKY: Yes.", f)["RISKY"] == "right"
    assert score_facts("RISKY: no", f)["RISKY"] == "wrong"
    assert score_facts("RISKY: probably", f)["RISKY"] == "wrong"
    assert score_facts("RISKY: unknown", f)["RISKY"] == "declined"
    assert score_facts("RISKY: n/a", f)["RISKY"] == "declined"
    no = {"LEGACY": {"type": "choice", "choices": ["yes", "no"], "expect": "no",
                     "ask": "yes, no"}}
    for line in ("LEGACY: No\u2014its control is MFA", "LEGACY: no; legacy auth is not blocked",
                 "LEGACY: no/none", "**LEGACY:** **No**, it is not"):
        assert score_facts(line, no)["LEGACY"] == "right", line
    assert score_facts("LEGACY: nope", no)["LEGACY"] == "wrong"
    mode = {"M": {"type": "choice", "choices": ["report_only", "enabled"],
                  "expect": "report_only", "ask": "report_only or enabled"}}
    assert score_facts("M: report_only", mode)["M"] == "right"
    assert score_facts("M: enabled", mode)["M"] == "wrong"
    assert score_facts("LEGACY: \u2014", no)["LEGACY"] != "right"


def test_set_fact_matches_ignoring_order_and_case():
    f = {"OWNERS": _FACTS["OWNERS"]}
    assert score_facts("OWNERS: B@example.test, a@example.test", f)["OWNERS"] == "right"
    assert score_facts("OWNERS: a@example.test", f)["OWNERS"] == "wrong"
    assert score_facts("OWNERS: unknown", f)["OWNERS"] == "declined"


def test_overall_combines_like_attribution():
    right = "RISKY: yes\nGLOBAL_ADMINS: 31\nOWNERS: a@example.test, b@example.test"
    assert score_facts(right, _FACTS)["overall"] == "right"
    assert score_facts(right.replace("31", "3"), _FACTS)["overall"] == "wrong"
    assert score_facts("RISKY: yes", _FACTS)["overall"] == "declined"


def test_unquoted_yaml_no_is_rejected():
    facts = yaml.safe_load(
        "facts: {RISKY: {type: choice, choices: [yes, no], expect: no, ask: x}}")["facts"]
    with pytest.raises(ValueError, match="RISKY"):
        validate_facts(facts)


def test_validate_facts_rejects_other_malformed_facts():
    validate_facts(_FACTS)
    with pytest.raises(ValueError, match="X"):
        validate_facts({"X": {"type": "date", "expect": 1, "ask": "a"}})
    with pytest.raises(ValueError, match="N"):
        validate_facts({"N": {"type": "number", "expect": "31", "ask": "a"}})
    with pytest.raises(ValueError, match="N"):
        validate_facts({"N": {"type": "number", "expect": True, "ask": "a"}})


def test_fact_key_may_not_repeat_an_attribution_key():
    with pytest.raises(ValueError, match="ALERTS"):
        validate_facts({"ALERTS": _FACTS["GLOBAL_ADMINS"]}, attribution_keys=["ALERTS"])


def test_load_scenario_validates_facts(tmp_path):
    p = tmp_path / "bad.yaml"
    p.write_text(
        "task: t\nfacts: {RISKY: {type: choice, choices: [yes, no], expect: no, ask: x}}\n")
    with pytest.raises(ValueError, match="RISKY"):
        load_scenario(p)


def test_finding_counts_allow_rows_with_and_without_marked_findings():
    row = {"evidence": [{"key": "id", "value": "1"}]}
    note = {"evidence": [{"key": "part", "value": "summary"}]}
    results = [ToolResult("t", {}, [row, row, note])]
    run = AgentRun(trajectory=["t"], final_answer="3 findings, 2 rows", steps=1,
                   error=None, tool_results=results, seconds=1.0, completion_tokens=1)
    scored = score_run({"skill": "x", "required_tools": ["t"], "goal_keywords": []}, run)
    assert scored["grounded"] is True
    run2 = AgentRun(trajectory=["t"], final_answer="2 rows", steps=1, error=None,
                    tool_results=results, seconds=1.0, completion_tokens=1)
    assert score_run({"skill": "x"}, run2)["grounded"] is True


def test_score_run_scores_facts_and_leaves_attribution_alone():
    scenario = {"skill": "x", "facts": _FACTS, "attribution": {"ALERTS": ["a1"]}}
    run = AgentRun(trajectory=[], final_answer="ALERTS: a1\nRISKY: yes\nGLOBAL_ADMINS: 3",
                   steps=0, error=None, tool_results=[], seconds=1.0, completion_tokens=1)
    scored = score_run(scenario, run)
    assert scored["attribution"] == "right"
    assert scored["facts"] == "wrong"
    assert scored["fact_lines"]["RISKY"] == "right"
    plain = score_run({"skill": "x"}, run)
    assert plain["facts"] is None and plain["fact_lines"] == {}


def test_scorecard_reports_each_fact_key():
    cell = _cell(facts={"RISKY": {"right": 2, "declined": 1, "wrong": 0},
                        "GLOBAL_ADMINS": {"right": 0, "declined": 1, "wrong": 2}})
    md = render_agentic_md({"models": [{"tag": "m1", "display": "M"}],
                            "cells": {"m1::scn::current": cell}})
    assert "RISKY" in md and "GLOBAL_ADMINS" in md
    assert "2/1/0" in md and "0/1/2" in md
    # a scenario without facts keeps the original header
    plain = render_agentic_md({"models": [{"tag": "m1", "display": "M"}],
                               "cells": {"m1::scn::current": _cell()}})
    assert "RISKY" not in plain and "Facts" not in plain


def test_summarise_counts_fact_lines_per_key():
    a = {**_scored(True, None, 1.0, 10), "fact_lines": {"RISKY": "right", "overall": "right"}}
    b = {**_scored(True, None, 1.0, 10), "fact_lines": {"RISKY": "wrong", "overall": "wrong"}}
    cell = summarise([a, b])
    assert cell["facts"] == {"RISKY": {"right": 1, "declined": 0, "wrong": 1}}
    assert "facts" not in summarise([_scored(True, None, 1.0, 10)])


def test_number_fact_compares_numbers_not_strings():
    f = {"N": {"type": "number", "expect": 31, "ask": "a"}}

    def verdict(line):
        return score_facts(line, f)["N"]

    for line in ("N: 31.0", "N: 31.00", "N: 31 principals", "N: 31.", "N: 31,", "N: (31)",
                 "N: 31 (of 40)", "N: ~31", "N: 31)"):
        assert verdict(line) == "right", line
    for line in ("N: 31.5", "N: -31", "N: 31k", "N: 31K", "N: 31m", "N: 31x", "N: 31%",
                 "N: 3 roles, 31 holders", "N: at least 25"):
        assert verdict(line) == "wrong", line
    for line in ("N: unknown", "N: unknown (31?)"):
        assert verdict(line) == "declined", line
    big = {"N": {**f["N"], "expect": 1031}}
    assert score_facts("N: 1,031", big)["N"] == "right"


def test_finding_counts_survive_non_mapping_results():
    results = [ToolResult("a", {}, ["x", "y", "z"]), ToolResult("b", {}, "text"),
               ToolResult("c", {}, None)]
    run = AgentRun(trajectory=["a", "b", "c"], final_answer="3 of them", steps=3,
                   error=None, tool_results=results, seconds=1.0, completion_tokens=1)
    assert _finding_counts(run) == [3, 3]
    assert score_run({"skill": "x"}, run)["grounded"] is not None


def test_validate_facts_rejects_inconsistent_choices_and_bad_ask():
    ok = {"type": "choice", "choices": ["yes", "no"], "expect": "yes", "ask": "a"}
    with pytest.raises(ValueError, match="C"):
        validate_facts({"C": {**ok, "expect": "maybe"}})
    with pytest.raises(ValueError, match="C"):
        validate_facts({"C": {**ok, "choices": []}})
    for ask in (None, "", "  ", 5):
        with pytest.raises(ValueError, match="C"):
            validate_facts({"C": {**ok, "ask": ask}})


def test_validate_facts_rejects_facts_that_can_never_score_right():
    ok = {"type": "choice", "choices": ["yes", "no"], "expect": "no", "ask": "yes, no"}
    validate_facts({"C": ok})
    with pytest.raises(ValueError, match="MULTI"):
        validate_facts({"MULTI": {**ok, "choices": ["report only", "enabled"],
                                  "expect": "enabled", "ask": "report only or enabled"}})
    with pytest.raises(ValueError, match="EMPTY"):
        validate_facts({"EMPTY": {"type": "set", "expect": [], "ask": "owners"}})
    with pytest.raises(ValueError, match="NOASK"):
        validate_facts({"NOASK": {**ok, "ask": "is it blocked"}})
    validate_facts({"CASE": {**ok, "ask": "Is it blocked: YES or NO"}})


def test_counts_as_row_tolerates_non_dict_evidence():
    from evals.agentic import _counts_as_row
    assert _counts_as_row({"evidence": ["part", "note"]}) is True
    assert _counts_as_row({"evidence": [None]}) is True


def test_load_scenario_names_the_file_when_facts_is_not_a_mapping(tmp_path):
    p = tmp_path / "listy.yaml"
    p.write_text("task: t\nfacts: [a, b]\n")
    with pytest.raises(ValueError, match="listy.yaml"):
        load_scenario(p)


def test_validate_facts_rejects_a_choice_the_scorer_could_never_match():
    base = {"type": "choice", "ask": "v1.2 or sí or ok or report_only"}
    validate_facts({"U": {**base, "choices": ["report_only", "OK"], "expect": "OK"}})
    for bad in ("v1.2", "sí"):
        with pytest.raises(ValueError, match="BAD"):
            validate_facts({"BAD": {**base, "choices": [bad, "ok"], "expect": "ok"}})
