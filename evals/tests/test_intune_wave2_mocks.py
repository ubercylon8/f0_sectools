"""The Intune wave 2 scenarios rest on one invented fleet (payloads/intune-wave2.json).

The "before" scenario's mocks are a frozen record of what the tools returned over that fleet
before the wave; these tests hold the fleet to the facts the scenarios ask for, and show
that the answers are not on the pages the old tools returned. The "after" scenario's mocks
must equal what the tools return today over the same fleet.
"""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from f0_intune_mcp import tools
from f0_sectools_core.auth.graph import GraphError
from f0_sectools_core.paging import is_row
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import Finding

from evals.agentic import SCENARIOS_DIR, load_scenario

SCENARIOS = Path(SCENARIOS_DIR)
PAYLOAD = SCENARIOS / "payloads" / "intune-wave2.json"
BEFORE = "intune-device-gaps-before.yaml"
AFTER = "intune-device-gaps.yaml"
DEVICES = "/deviceManagement/managedDevices"
SUMMARY = "/deviceManagement/deviceCompliancePolicyDeviceStateSummary"
WORST = "LT-FIN-0417"


def payload() -> dict[str, Any]:
    data = json.loads(PAYLOAD.read_text())
    assert isinstance(data, dict)
    return data


def scenario_now() -> datetime:
    return datetime.strptime(payload()["_now"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)


class FakeIntune:
    """Answers the Intune tools from the payload, with the platform's behaviour as probed:
    the two filters the tools send are applied, a filter on encryption is refused, a page
    carries a next link when more rows exist, and `@odata.count` echoes the page."""

    def __init__(self, data: dict[str, Any]) -> None:
        self.devices: list[dict[str, Any]] = data[DEVICES]
        self.summary: dict[str, Any] = data[SUMMARY]

    def _rows(self, params: dict[str, Any] | None) -> list[dict[str, Any]]:
        flt = str((params or {}).get("$filter") or "")
        rows = list(self.devices)
        if not flt:
            return rows
        state = re.fullmatch(r"complianceState eq '(\w+)'", flt)
        if state:
            return [d for d in rows if d["complianceState"] == state.group(1)]
        sync = re.fullmatch(r"lastSyncDateTime le (\S+)", flt)
        if sync:
            return [d for d in rows if d["lastSyncDateTime"] <= sync.group(1)]
        raise GraphError(400, "filter not supported")

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if path == SUMMARY:
            return dict(self.summary)
        assert path == DEVICES, path
        rows = self._rows(params)
        top = int((params or {}).get("$top", 1000))
        page: dict[str, Any] = {"value": rows[:top], "@odata.count": len(rows[:top])}
        if len(rows) > top:
            page["@odata.nextLink"] = "next"
        return page

    async def get_up_to(
        self, path: str, params: dict[str, Any] | None = None, *, cap: int, max_pages: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]:
        assert path == DEVICES, path
        rows = self._rows(params)
        return rows[:cap], len(rows) > cap


def dump(findings: list[Finding]) -> list[dict[str, Any]]:
    return [redact_finding(f).model_dump() for f in findings]


def concise(obj: Any) -> Any:
    """Drop None and empty lists, as the scenario files are written."""
    if isinstance(obj, dict):
        return {k: concise(v) for k, v in obj.items() if v is not None and v != []}
    if isinstance(obj, list):
        return [concise(v) for v in obj]
    return obj


def _raw(scenario: str) -> dict[str, Any]:
    data = yaml.safe_load((SCENARIOS / scenario).read_text())
    assert isinstance(data, dict)
    return data


def _evidence(finding: dict[str, Any], key: str) -> str | None:
    for e in finding.get("evidence", []):
        if e["key"] == key:
            return str(e["value"])
    return None


# ---- the fleet holds the facts the scenarios ask for (counted here, not by the tools) ----

def _truth() -> dict[str, Any]:
    cutoff = scenario_now() - timedelta(days=30)
    devices = payload()[DEVICES]

    def synced(d: dict[str, Any]) -> datetime:
        return datetime.strptime(d["lastSyncDateTime"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)

    unencrypted = {d["id"] for d in devices
                   if d["isEncrypted"] is False and d["operatingSystem"] != "Linux"}
    stale = {d["id"] for d in devices if synced(d) < cutoff}
    noncompliant = {d["id"] for d in devices if d["complianceState"] == "noncompliant"}
    return {"devices": devices, "unencrypted": unencrypted, "stale": stale,
            "noncompliant": noncompliant, "cutoff": cutoff}


def test_the_fleet_holds_the_counts_the_scenarios_ask_for():
    t = _truth()
    facts = load_scenario(SCENARIOS / BEFORE)["facts"]
    assert len(t["unencrypted"]) == facts["UNENCRYPTED"]["expect"] == 29
    assert len(t["stale"]) == facts["STALE"]["expect"] == 34
    assert len(t["stale"] & t["unencrypted"]) == facts["STALE_UNENCRYPTED"]["expect"] == 11
    assert facts["WORST"]["expect"] == [WORST]


def test_linux_devices_all_report_unencrypted_and_would_inflate_a_naive_count():
    t = _truth()
    linux = [d for d in t["devices"] if d["operatingSystem"] == "Linux"]
    assert len(linux) == 8 and all(d["isEncrypted"] is False for d in linux)
    naive = sum(1 for d in t["devices"] if d["isEncrypted"] is False)
    assert naive == 37  # the number a model reaches if Linux is counted


def test_only_three_devices_have_all_three_gaps_and_the_worst_is_named():
    t = _truth()
    all_three = t["unencrypted"] & t["stale"] & t["noncompliant"]
    names = {d["deviceName"]: d for d in t["devices"] if d["id"] in all_three}
    assert set(names) == {WORST, "LT-OPS-0733", "LT-SAL-0152"}
    # company-owned before personal, then longest since last sync
    assert names[WORST]["managedDeviceOwnerType"] == "company"
    assert names["LT-OPS-0733"]["managedDeviceOwnerType"] == "company"
    assert names["LT-SAL-0152"]["managedDeviceOwnerType"] == "personal"
    assert names[WORST]["lastSyncDateTime"] < names["LT-OPS-0733"]["lastSyncDateTime"]


def test_device_names_are_unique_in_the_fleet():
    names = [d["deviceName"] for d in payload()[DEVICES]]
    assert len(set(names)) == len(names) == 160


# ---- the "before" record: what the old tools showed does not hold the answers ----

def test_before_scenario_loads_and_asks_the_four_facts():
    s = load_scenario(SCENARIOS / BEFORE)
    assert list(s["facts"]) == ["UNENCRYPTED", "STALE", "STALE_UNENCRYPTED", "WORST"]


def test_before_summary_has_no_encryption_or_stale_count():
    summary = _raw(BEFORE)["mocks"]["get_compliance_summary"]
    keys = {e["key"] for f in summary for e in f["evidence"]}
    assert not any("encrypt" in k or "stale" in k for k in keys)


def test_before_stale_page_is_25_rows_and_a_note_without_a_total():
    mock = _raw(BEFORE)["mocks"]["list_stale_devices"]
    rows = [f for f in mock if is_row(f)]
    notes = [f for f in mock if not is_row(f)]
    assert len(rows) == 25 and len(notes) == 1
    assert _evidence(notes[0], "total") is None


def test_before_pages_do_not_show_the_worst_device_or_the_right_counts():
    mocks = _raw(BEFORE)["mocks"]
    text = json.dumps(mocks)
    for name in (WORST, "LT-OPS-0733", "LT-SAL-0152"):
        assert name not in text
    stale_rows = [f for f in mocks["list_stale_devices"] if is_row(f)]
    both = [f for f in stale_rows if _evidence(f, "encrypted") == "False"]
    assert len(both) != 11          # a count taken from the page is not the answer


# ---- the "after" scenario: the mocks are what the tools return today over the same fleet ----

async def _today(tool: str, *args: Any) -> list[dict[str, Any]]:
    fn = getattr(tools, tool)
    return dump(await fn(FakeIntune(payload()), *args, now=scenario_now()))


KEYWORDS = "intune-coverage-gap-review.yaml"      # the older, keyword-only scenario


def _after_mock(tool: str, case: str | None = None, scenario: str = AFTER) -> list[dict[str, Any]]:
    entry = _raw(scenario)["mocks"][tool]
    if isinstance(entry, dict):
        entry = entry["cases"][case] if case else entry["default"]
    return [Finding.model_validate(m).model_dump() for m in entry]


@pytest.mark.parametrize("tool,args,case", [
    ("get_compliance_summary", (), None),
    ("list_stale_devices", (), None),
    ("list_managed_devices", (), None),
    ("list_managed_devices", ("noncompliant",), "noncompliant"),
])
async def test_after_mocks_are_what_the_tools_return_today(tool, args, case):
    assert _after_mock(tool, case) == await _today(tool, *args)
    # the keyword-only scenario asks the same question of the same tool output
    assert _after_mock(tool, case, KEYWORDS) == await _today(tool, *args)


def test_keyword_scenario_asks_the_same_question_without_fact_lines():
    old, new = load_scenario(SCENARIOS / KEYWORDS), load_scenario(SCENARIOS / AFTER)
    assert old["skill"] == new["skill"] and old["task"] == new["task"]
    assert not old.get("facts")


async def test_summary_today_says_the_list_matches_the_platforms_counts():
    summary = (await _today("get_compliance_summary"))[0]
    assert _evidence(summary, "device_list_matches_compliance_counts") == "yes"


def test_after_scenario_keeps_the_before_question():
    before, after = load_scenario(SCENARIOS / BEFORE), load_scenario(SCENARIOS / AFTER)
    for key in ("skill", "task", "facts", "required_tools", "goal_keywords"):
        assert after[key] == before[key], key


async def test_summary_today_gives_the_three_counts_the_scenario_asks_for():
    summary = (await _today("get_compliance_summary"))[0]
    facts = load_scenario(SCENARIOS / AFTER)["facts"]
    assert _evidence(summary, "devices_unencrypted") == str(facts["UNENCRYPTED"]["expect"])
    assert _evidence(summary, "devices_stale") == str(facts["STALE"]["expect"])
    assert _evidence(summary, "stale_and_unencrypted") == str(
        facts["STALE_UNENCRYPTED"]["expect"])


async def test_summary_today_reconciles_with_the_platforms_own_counts_and_the_fleet():
    t = _truth()
    summary = (await _today("get_compliance_summary"))[0]
    assert _evidence(summary, "device_list") == "complete"
    assert _evidence(summary, "devices_in_list") == _evidence(summary, "devices_total") == "160"
    assert _evidence(summary, "devices_noncompliant") == str(len(t["noncompliant"]))
    assert _evidence(summary, "devices_encryption_not_reported") == "8"     # the Linux devices
    assert _evidence(summary, "all_three_gaps") == "3"
    assert _evidence(summary, "stale_and_noncompliant") == str(len(t["stale"] & t["noncompliant"]))
    assert _evidence(summary, "unencrypted_and_noncompliant") == str(
        len(t["unencrypted"] & t["noncompliant"]))
    two_or_more = sum(1 for d in t["devices"] if sum(
        d["id"] in t[k] for k in ("unencrypted", "stale", "noncompliant")) >= 2)
    assert _evidence(summary, "devices_with_two_or_more_gaps") == str(two_or_more)


async def test_stale_list_today_leads_with_the_worst_device_and_states_the_total():
    stale = await _today("list_stale_devices")
    rows = [f for f in stale if is_row(f)]
    assert [f["entity"]["name"] for f in rows[:3]] == [WORST, "LT-OPS-0733", "LT-SAL-0152"]
    assert _evidence(rows[0], "gaps") == "unencrypted, stale, noncompliant"
    assert len(rows) == 25                      # a count of the rows is still not the answer
    note = stale[-1]
    assert not is_row(note) and _evidence(note, "total") == "34"
    both = [f for f in rows if "unencrypted" in (_evidence(f, "gaps") or "")]
    assert len(both) == 11                      # all of them are on the page, at the top


async def test_no_linux_device_is_called_unencrypted_in_any_row_today():
    linux = {d["id"] for d in payload()[DEVICES] if d["operatingSystem"] == "Linux"}
    seen = 0
    for tool, args in (("list_stale_devices", ()), ("list_managed_devices", ()),
                       ("list_managed_devices", ("noncompliant",))):
        for f in await _today(tool, *args):
            if is_row(f) and f["entity"]["id"] in linux:
                seen += 1
                assert _evidence(f, "encrypted") == "not reported"
                assert "unencrypted" not in (_evidence(f, "gaps") or "")
    assert seen                                  # the pages do show Linux devices
