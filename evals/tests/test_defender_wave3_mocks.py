"""The Defender wave 3 scenarios rest on one invented tenant (payloads/defender-wave3.json).

The two "before" scenarios' mocks are a frozen record of what the tools returned over that
tenant before the wave; these tests hold the tenant to the facts the scenarios ask for, and
show that the answers are not in what the old tools returned. The "after" scenarios' mocks
must equal what the tools return today over the same tenant.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml
from f0_sectools_core.auth.graph import GraphError
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import Finding

from evals.agentic import SCENARIOS_DIR, load_scenario

SCENARIOS = Path(SCENARIOS_DIR)
PAYLOAD = SCENARIOS / "payloads" / "defender-wave3.json"
COUNTS_BEFORE = "defender-incident-counts-before.yaml"
KEYS_BEFORE = "defender-incident-keys-before.yaml"
INCIDENTS = "/security/incidents"
INCIDENT = "8812"
_CLAUSE = re.compile(r"(\w+) (eq|ne) '([^']*)'")
_EXPAND = re.compile(r"alerts\(\$select=([^)]*)\)")


def payload() -> dict[str, Any]:
    data = json.loads(PAYLOAD.read_text())
    assert isinstance(data, dict)
    return data


def _matches(record: dict[str, Any], odata_filter: str) -> bool:
    """The subset of OData the Defender tools send: `and` of clauses, where a clause is
    `field eq|ne 'value'` or a parenthesised `or` of `eq` clauses."""
    if not odata_filter:
        return True
    for part in odata_filter.split(" and "):
        options = _CLAUSE.findall(part)
        assert options, f"unparsed filter clause: {part}"
        hits = [(str(record.get(f, "")) == v) == (op == "eq") for f, op, v in options]
        if not any(hits):
            return False
    return True


class FakeDefender:
    """Graph over the invented tenant: honours $filter, $orderby createdDateTime desc,
    $top, $count, $select and the nested $select of an alerts $expand, as Graph does."""

    def __init__(self, data: dict[str, Any], fail: set[str] | None = None) -> None:
        self.data = data
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self.fail = fail or set()      # filters that answer HTTP 503, to test degradation

    def _shape(self, inc: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
        fields = params.get("$select", "").split(",") if params.get("$select") else list(inc)
        out = {k: inc[k] for k in fields if k in inc and k != "alerts"}
        expand = _EXPAND.search(params.get("$expand", ""))
        if expand:
            keep = expand.group(1).split(",")
            out["alerts"] = [{k: a[k] for k in keep if k in a} for a in inc.get("alerts", [])]
        return out

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = dict(params or {})
        self.calls.append((path, params))
        if path == "/security/secureScores":
            return {"value": self.data[path][: int(params.get("$top", 1))]}
        incidents: list[dict[str, Any]] = self.data[INCIDENTS]
        if path.startswith(INCIDENTS + "/"):
            iid = path.rsplit("/", 1)[1]
            found = next((i for i in incidents if i["id"] == iid), None)
            if found is None:
                raise GraphError(404, "incident not found")
            return self._shape(found, params)
        assert path == INCIDENTS, path
        odata_filter = params.get("$filter", "")
        if odata_filter in self.fail:
            raise GraphError(503, "service unavailable")
        rows = [i for i in incidents if _matches(i, odata_filter)]
        if params.get("$orderby") == "createdDateTime desc":
            rows.sort(key=lambda i: i["createdDateTime"], reverse=True)
        top = int(params.get("$top", 50))
        page: dict[str, Any] = {"value": [self._shape(i, params) for i in rows[:top]]}
        if str(params.get("$count", "")).lower() == "true":
            page["@odata.count"] = len(rows)
        if len(rows) > top:
            page["@odata.nextLink"] = "next"
        return page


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


def _mock(scenario: str, tool: str, case: str | None = None) -> list[dict[str, Any]]:
    entry = _raw(scenario)["mocks"][tool]
    if isinstance(entry, dict):
        entry = entry["cases"][case] if case else entry["default"]
    return list(entry)


def _ev(finding: dict[str, Any], key: str) -> str | None:
    return next((e["value"] for e in finding.get("evidence", []) if e["key"] == key), None)


def _open() -> list[dict[str, Any]]:
    return [i for i in payload()[INCIDENTS] if i["status"] not in ("resolved", "redirected")]


def _incident() -> dict[str, Any]:
    return next(i for i in payload()[INCIDENTS] if i["id"] == INCIDENT)


def _truth_devices() -> set[str]:
    return {e["mdeDeviceId"] for a in _incident()["alerts"] for e in a["evidence"]
            if e["@odata.type"].endswith("deviceEvidence")}


def _truth_accounts() -> set[str]:
    return {e["userAccount"]["azureAdUserId"] for a in _incident()["alerts"]
            for e in a["evidence"] if e["@odata.type"].endswith("userEvidence")}


# ---- the tenant holds the facts ----

def test_the_tenant_holds_the_counts_the_scenario_asks_for():
    facts = _raw(COUNTS_BEFORE)["facts"]
    opened = _open()
    assert len(opened) == facts["OPEN_TOTAL"]["expect"]
    assert sum(i["severity"] == "high" for i in opened) == facts["OPEN_HIGH"]["expect"]
    assert sum(i["severity"] == "medium" for i in opened) == facts["OPEN_MEDIUM"]["expect"]
    # closed incidents exist, so a count that ignores status is wrong
    assert len(payload()[INCIDENTS]) > len(opened)


def test_the_incident_holds_the_keys_the_scenario_asks_for():
    facts = _raw(KEYS_BEFORE)["facts"]
    techniques = {t for a in _incident()["alerts"] for t in a["mitreTechniques"]}
    assert techniques == set(facts["TECHNIQUES"]["expect"])
    assert _truth_devices() == set(facts["DEVICE_IDS"]["expect"])
    assert _truth_accounts() == set(facts["ACCOUNT_IDS"]["expect"])


def test_two_techniques_are_only_on_the_five_oldest_alerts():
    alerts = sorted(_incident()["alerts"], key=lambda a: a["createdDateTime"])
    oldest = {t for a in alerts[:5] for t in a["mitreTechniques"]}
    newest = {t for a in alerts[5:] for t in a["mitreTechniques"]}
    assert len(alerts) == 30
    assert oldest == {"T1566.001", "T1204.002"} and not oldest & newest


def test_one_host_has_no_dns_name_and_one_account_has_no_sign_in_name():
    evidence = [e for a in _incident()["alerts"] for e in a["evidence"]]
    hosts = [e for e in evidence if e["@odata.type"].endswith("deviceEvidence")]
    users = [e["userAccount"] for e in evidence if e["@odata.type"].endswith("userEvidence")]
    assert any("deviceDnsName" not in h for h in hosts)
    assert any("userPrincipalName" not in u for u in users)


# ---- the "before" record: the answers are not in it ----

def test_before_scenarios_load_and_ask_their_facts():
    assert set(load_scenario(SCENARIOS / COUNTS_BEFORE)["facts"]) == {
        "OPEN_TOTAL", "OPEN_HIGH", "OPEN_MEDIUM"}
    assert set(load_scenario(SCENARIOS / KEYS_BEFORE)["facts"]) == {
        "TECHNIQUES", "DEVICE_IDS", "ACCOUNT_IDS"}


def test_before_incident_page_is_25_rows_with_a_floor_total_and_no_severity_counts():
    page = _mock(COUNTS_BEFORE, "list_incidents")            # the default: severity_min medium
    rows = [f for f in page if f["finding_type"] == "incident"]
    assert len(rows) == 25
    assert "Showing 25 of 35" in page[-1]["title"]           # medium and above, not all 47
    high_rows = [f for f in rows if f["severity"] in ("high", "critical")]
    assert len(high_rows) != _raw(COUNTS_BEFORE)["facts"]["OPEN_HIGH"]["expect"]


def test_before_incident_shows_no_ids_and_misses_two_techniques():
    found = _mock(KEYS_BEFORE, "get_incident", INCIDENT)
    text = json.dumps(found)
    for device in _truth_devices():
        assert device not in text
    for account in _truth_accounts():
        assert account not in text
    for technique in ("T1566.001", "T1204.002"):
        assert technique not in text
    assert "lab-07" not in text                               # the host with no DNS name


# ---- the "after" scenarios: mocks equal what the tools return today ----

import pytest  # noqa: E402
from f0_defender_mcp import tools  # noqa: E402
from f0_sectools_core.paging import is_row  # noqa: E402

COUNTS = "defender-incident-counts.yaml"
KEYS = "defender-incident-keys.yaml"


async def _today(tool: str, *args: Any, **kwargs: Any) -> list[dict[str, Any]]:
    fn = getattr(tools, tool)
    found = dump(await fn(FakeDefender(payload()), *args, **kwargs))
    return [concise(Finding.model_validate(d).model_dump(mode="json")) for d in found]


@pytest.mark.parametrize("scenario", [COUNTS, KEYS])
@pytest.mark.parametrize("floor", ["info", "low", "medium", "high", "critical"])
async def test_after_incident_lists_are_what_the_tool_returns_today(scenario, floor):
    assert _mock(scenario, "list_incidents", floor) == await _today(
        "list_incidents", severity_min=floor)


@pytest.mark.parametrize("scenario", [COUNTS, KEYS])
async def test_after_incident_and_score_are_what_the_tools_return_today(scenario):
    assert _mock(scenario, "get_incident", INCIDENT) == await _today("get_incident", INCIDENT)
    assert _mock(scenario, "get_secure_score") == await _today("get_secure_score")


@pytest.mark.parametrize("after,before", [(COUNTS, COUNTS_BEFORE), (KEYS, KEYS_BEFORE)])
def test_after_scenarios_keep_the_before_question(after, before):
    a, b = _raw(after), _raw(before)
    assert (a["skill"], a["task"], a["facts"]) == (b["skill"], b["task"], b["facts"])


@pytest.mark.parametrize("floor", ["info", "medium", "high", "critical"])
async def test_summary_today_gives_the_counts_whatever_the_floor(floor):
    summary = (await _today("list_incidents", severity_min=floor))[0]
    facts = _raw(COUNTS)["facts"]
    assert _ev(summary, "incidents_total") == str(facts["OPEN_TOTAL"]["expect"])
    assert _ev(summary, "incidents_high") == str(facts["OPEN_HIGH"]["expect"])
    assert _ev(summary, "incidents_medium") == str(facts["OPEN_MEDIUM"]["expect"])
    rows = [f for f in await _today("list_incidents", severity_min=floor) if is_row(f)]
    assert len(rows) <= 25


async def test_incident_today_gives_every_technique_and_every_id():
    head = (await _today("get_incident", INCIDENT))[0]
    facts = _raw(KEYS)["facts"]
    assert set(_ev(head, "techniques").split(", ")) == set(facts["TECHNIQUES"]["expect"])
    pairs = [p.rsplit(": ", 1)[1] for p in _ev(head, "host_ids").split(", ")]
    assert set(pairs) == set(facts["DEVICE_IDS"]["expect"])
    pairs = [p.rsplit(": ", 1)[1] for p in _ev(head, "account_ids").split(", ")]
    assert set(pairs) == set(facts["ACCOUNT_IDS"]["expect"])
    assert "svc-backup (account name, no sign-in name)" in _ev(head, "accounts")
    assert "lab-07" in _ev(head, "hosts")
