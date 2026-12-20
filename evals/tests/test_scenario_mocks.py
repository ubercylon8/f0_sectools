"""Ties the "before" Entra scenarios' mocks to the code that produces them.

Each scenario's `mocks` entry for an Entra tool must be exactly what that tool
returns today for the invented tenant in `evals/scenarios/payloads/entra-wave1.json`.
`FakeGraph` answers the Graph reads from that file by path, honouring what today's
tools rely on ($filter on a simple `eq ... or eq ...`, $orderby, $top with a
nextLink when it truncates), so a mock cannot drift from the tool without this
test failing. No model, no network. Mocks are compared after validating them as
Findings, because scenario files omit the defaults (None, empty lists).

`render_mocks` is the helper the mocks were generated with: run once, paste.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from f0_defender_mcp.crypto import _QUERIES, get_cryptography_inventory
from f0_entra_mcp.tools import (
    get_mfa_registration,
    get_user_risk,
    list_conditional_access_policies,
    list_directory_changes,
    list_privileged_role_assignments,
    list_risk_detections,
    list_risky_users,
    list_sign_ins,
)
from f0_sectools_core.auth.graph import GraphError
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import Finding
from f0_tenable_mcp.crypto import get_cryptography_exposure

from evals.agentic import SCENARIOS_DIR, load_scenario

SCENARIOS = Path(SCENARIOS_DIR)
PAYLOADS = SCENARIOS / "payloads" / "entra-wave1.json"

USER_RISK = "cross-platform-user-risk-before.yaml"
PRIVILEGED = "entra-privileged-access-before.yaml"
CONDITIONAL = "entra-conditional-access-before.yaml"
USER_RISK_AFTER = "cross-platform-user-risk.yaml"
PRIVILEGED_AFTER = "entra-privileged-access.yaml"
CONDITIONAL_AFTER = "entra-conditional-access.yaml"

INCIDENT_USER = "j.ortega@corp.example"
LOOKALIKE_ADMIN = "j.ortega.adm@corp.example"

TOOL_FNS = {
    "list_risky_users": list_risky_users,
    "list_risk_detections": list_risk_detections,
    "list_privileged_role_assignments": list_privileged_role_assignments,
    "list_conditional_access_policies": list_conditional_access_policies,
    "get_user_risk": get_user_risk,
    "get_mfa_registration": get_mfa_registration,
    "list_directory_changes": list_directory_changes,
    "list_sign_ins": list_sign_ins,
    "get_cryptography_inventory": get_cryptography_inventory,
    "get_cryptography_exposure": get_cryptography_exposure,
}
# The after scenarios use the tools as they are today; each mock must equal what the tool
# returns over the payload. `get_user_risk` is keyed by its `user` argument (see
# test_user_risk_after_mock_is_keyed_by_user).
AFTER_CASES = [
    (USER_RISK_AFTER, "list_risky_users"),
    (USER_RISK_AFTER, "list_risk_detections"),
    (PRIVILEGED_AFTER, "list_privileged_role_assignments"),
    (CONDITIONAL_AFTER, "list_conditional_access_policies"),
]
BEFORE_CASES = [
    (USER_RISK, "list_risky_users"),
    (USER_RISK, "list_risk_detections"),
    # PRIVILEGED / list_privileged_role_assignments is deliberately absent: its mock is a
    # frozen record of the tool at commit 9f3d98f (measured 2026-12-06), from before the
    # tool gained a leading summary. It is not regenerated and no longer tied to the tool.
    # CONDITIONAL / list_conditional_access_policies is deliberately absent too: its mock is
    # a frozen record of the tool at commit 9f3d98f (measured 2026-12-06), from before each
    # policy carried its controls and scope and the tool gained a leading summary.
]


class FakeGraph:
    """Answers `get` / `get_all` from the payload file, keyed by Graph path."""

    def __init__(self, payloads: dict[str, Any]) -> None:
        self.payloads = payloads

    def _items(self, path: str) -> Any:
        parent, _, member = path.rpartition("/")
        if path not in self.payloads and isinstance(self.payloads.get(parent), list):
            # one member of a collection, addressed by its id (/collection/<id>)
            for item in self.payloads[parent]:
                if item.get("id") == member:
                    return item
        if path not in self.payloads:
            raise GraphError(404, f"no payload for {path}")
        return self.payloads[path]

    @staticmethod
    def _filtered(items: list[dict], flt: str) -> list[dict]:
        # `a eq 'x' and (b eq 'y' or c eq 'z')`, the shape get_user_risk's detections read uses
        conj = re.fullmatch(r"(\w+ eq '[^']*') and \((.+)\)", flt)
        if conj:
            return FakeGraph._filtered(FakeGraph._filtered(items, conj.group(1)), conj.group(2))
        wanted = re.findall(r"(\w+) eq '([^']*)'", flt)
        if not wanted or re.sub(r"(\w+) eq '([^']*)'|\s+or\s+", "", flt).strip():
            raise AssertionError(f"FakeGraph only reads `a eq 'x' or b eq 'y'` filters: {flt!r}")
        return [i for i in items if any(str(i.get(k)) == v for k, v in wanted)]

    @staticmethod
    def _field(item: dict, path: str) -> Any:
        value: Any = item
        for part in path.split("/"):
            value = value.get(part) if isinstance(value, dict) else None
        return value

    @classmethod
    def _clause(cls, item: dict, clause: str) -> bool:
        """One clause of the filters the MFA report and the two log tools send."""
        if re.fullmatch(r"\w+DateTime ge \S+", clause):
            return True  # the payload IS the window; its dates are fixed
        if clause.startswith("(") and clause.endswith(")"):
            return any(cls._clause(item, c) for c in clause[1:-1].split(" or "))
        m = re.fullmatch(r"(\w+)/any\(t: t eq '([^']*)'\)", clause)
        if m:
            return m.group(2) in (item.get(m.group(1)) or [])
        m = re.fullmatch(r"(\w+)/any\(t: t/(\w+) eq '([^']*)'\)", clause)
        if m:
            return any(t.get(m.group(2)) == m.group(3) for t in item.get(m.group(1)) or [])
        m = re.fullmatch(r"([\w/]+) (eq|ne) (true|false|\d+|'[^']*')", clause)
        if not m:
            raise AssertionError(f"FakeGraph does not read the clause {clause!r}")
        raw = m.group(3)
        want: Any = raw[1:-1] if raw.startswith("'") else (
            raw == "true" if raw in ("true", "false") else int(raw))
        return (cls._field(item, m.group(1)) == want) == (m.group(2) == "eq")

    @classmethod
    def _where(cls, items: list[dict], flt: str) -> list[dict]:
        """`a and b and (c or d)`: every clause must hold."""
        clauses = re.split(r" and (?![^(]*\))", flt)
        return [i for i in items if all(cls._clause(i, c) for c in clauses)]

    async def get_up_to(
        self, path: str, params: dict[str, Any] | None = None, *, cap: int
    ) -> tuple[list[dict[str, Any]], bool]:
        params = params or {}
        for key in params:
            if key not in ("$filter", "$top", "$select"):
                raise AssertionError(f"FakeGraph.get_up_to does not implement {key}")
        items = self._where(list(self._items(path)), params.get("$filter", ""))
        if "$select" in params:
            keep = set(params["$select"].split(","))
            items = [{k: v for k, v in i.items() if k in keep} for i in items]
        return items[:cap], len(items) > cap

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = params or {}
        for key in params:
            if key not in ("$filter", "$orderby", "$top", "$select", "$count"):
                raise AssertionError(f"FakeGraph.get does not implement {key}")
        data = self._items(path)
        if isinstance(data, dict):
            return data
        items = list(data)
        if path.startswith("/reports/"):
            # the MFA report: `a eq 'x' and b eq true`, and the platform's own count
            items = self._where(items, params.get("$filter", ""))
            page_ = {"@odata.count": len(items)} if params.get("$count") == "true" else {}
            if "$orderby" in params:
                items.sort(key=lambda i: str(i.get(params["$orderby"], "")))
            return {**page_, "value": items[: int(params.get("$top", len(items)))]}
        if "$count" in params:
            raise AssertionError(f"FakeGraph.get does not count {path}")
        if "$filter" in params:
            items = self._filtered(items, params["$filter"])
        if "$orderby" in params:
            field, _, direction = params["$orderby"].partition(" ")
            items.sort(key=lambda i: str(i.get(field, "")), reverse=direction == "desc")
        if "$select" in params:
            keep = set(params["$select"].split(","))
            items = [{k: v for k, v in i.items() if k in keep} for i in items]
        page: dict[str, Any] = {}
        top = params.get("$top")
        if top is not None and len(items) > int(top):
            items = items[: int(top)]
            page["@odata.nextLink"] = f"https://graph.example.test{path}?$skiptoken=next"
        page["value"] = items
        return page

    async def get_all(
        self, path: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        # The payload already embeds each assignment's `principal`, which is all the one
        # $expand the tools use asks for; any other param would be silently ignored.
        for key, value in (params or {}).items():
            if (key, value) != ("$expand", "principal"):
                raise AssertionError(f"FakeGraph.get_all does not implement {key}={value!r}")
        data = self._items(path)
        assert isinstance(data, list), path
        return list(data)


def _payloads() -> dict[str, Any]:
    result = json.loads(PAYLOADS.read_text())
    assert isinstance(result, dict)
    return result


CRYPTO_PAYLOADS = SCENARIOS / "payloads" / "cryptography-inventory.json"
# The Tenable tool takes "now" so the mocks do not age; every host's last_seen is relative to it.
CRYPTO_NOW = datetime(2026, 12, 1, tzinfo=UTC)
_QUERY_NAMES = {text: name for name, text in _QUERIES.items()}


class FakeHunt:
    """Answers the Defender tool's hunting queries from the payload's `defender` section,
    keyed by query name (the five fixed query texts in f0_defender_mcp.crypto)."""

    def __init__(self, payloads: dict[str, Any]) -> None:
        self.rows = payloads["defender"]

    async def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        assert path == "/security/runHuntingQuery", path
        assert set(body) == {"Query"}, body
        return {"results": self.rows[_QUERY_NAMES[body["Query"]]]}


class FakeTenable:
    """Answers a plugin's `/outputs` read from the payload's `tenable` section, by plugin id."""

    def __init__(self, payloads: dict[str, Any]) -> None:
        self.outputs = payloads["tenable"]

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        _, workbenches, vulns, plugin, leaf = path.split("/")
        assert (workbenches, vulns, leaf) == ("workbenches", "vulnerabilities", "outputs"), path
        assert not params, params
        answer = self.outputs[plugin]
        assert isinstance(answer, dict)
        return answer


# A tool's payload file and the fake that answers it; every other tool reads entra-wave1.json
# through FakeGraph.
PAYLOAD_FILES = {
    "get_cryptography_inventory": CRYPTO_PAYLOADS,
    "get_cryptography_exposure": CRYPTO_PAYLOADS,
}
CLIENTS: dict[str, Callable[[dict[str, Any]], Any]] = {
    "get_cryptography_inventory": FakeHunt,
    "get_cryptography_exposure": FakeTenable,
}


async def run_tool(
    tool: str, payloads: dict[str, Any] | None = None, **kwargs: Any
) -> list[dict]:
    """What the real tool returns over the payload, as the eval's mocks are shaped.

    `payloads` replaces the payload file (a fake platform built from some other source).
    """
    if payloads is None:
        payloads = json.loads(PAYLOAD_FILES.get(tool, PAYLOADS).read_text())
    if tool == "get_cryptography_exposure":
        kwargs.setdefault("now", CRYPTO_NOW)
    client = CLIENTS.get(tool, FakeGraph)(payloads)
    findings = await TOOL_FNS[tool](client, **kwargs)  # type: ignore[arg-type]
    return [redact_finding(f).model_dump() for f in findings]


def _concise(obj: Any) -> Any:
    """Drop None and empty lists, as hand-written scenario mocks do."""
    if isinstance(obj, dict):
        return {k: _concise(v) for k, v in obj.items() if v is not None and v != []}
    if isinstance(obj, list):
        return [_concise(v) for v in obj]
    return obj


async def render_mocks(
    tool: str, payloads: dict[str, Any] | None = None, **kwargs: Any
) -> list[dict]:
    """Mocks for `tool`, plain JSON-able dicts. Used once to generate the scenario files."""
    got = [
        Finding.model_validate(d).model_dump(mode="json")
        for d in await run_tool(tool, payloads, **kwargs)
    ]
    return [_concise(d) for d in got]


def _mock(scenario: str, tool: str) -> list[dict]:
    raw = yaml.safe_load((SCENARIOS / scenario).read_text())
    assert tool in raw["mocks"], f"{scenario} has no own mock for {tool}"
    mocks = raw["mocks"][tool]
    assert isinstance(mocks, list)
    return mocks


def _evidence(finding: dict, key: str) -> str | None:
    for e in finding.get("evidence", []):
        if e["key"] == key:
            return str(e["value"])
    return None


@pytest.mark.parametrize("scenario,tool", BEFORE_CASES)
async def test_before_mocks_are_what_the_tools_return_today(scenario, tool):
    want = await run_tool(tool)
    have = [Finding.model_validate(m).model_dump() for m in _mock(scenario, tool)]
    assert have == want


@pytest.mark.parametrize("scenario,tool", AFTER_CASES)
async def test_after_mocks_are_what_the_tools_return_today(scenario, tool):
    want = await run_tool(tool)
    have = [Finding.model_validate(m).model_dump() for m in _mock(scenario, tool)]
    assert have == want


def _user_risk_entry() -> dict:
    entry = yaml.safe_load((SCENARIOS / USER_RISK_AFTER).read_text())["mocks"]["get_user_risk"]
    assert isinstance(entry, dict)
    return entry


INCIDENT_USER_ID = "a0ad5f03-8ad1-597a-801e-087ac0bfba32"
LOOKALIKE_ADMIN_ID = "a4128d18-31ca-5690-b14d-f9289436054e"
# Every identifier of the two accounts that a model can read in the scenario's mocks (the
# incident's `accounts`, the risky-user and detection entities, the get_user_risk answers
# themselves), with the sign-in name the tool's answer names.
USER_RISK_IDENTIFIERS = {
    INCIDENT_USER: INCIDENT_USER,
    INCIDENT_USER_ID: INCIDENT_USER,
    LOOKALIKE_ADMIN: LOOKALIKE_ADMIN,
    LOOKALIKE_ADMIN_ID: LOOKALIKE_ADMIN,
}
# What the mock's `default` answers: an input that is not a sign-in name or an object id.
DEFAULT_INPUT = "that value"


def test_user_risk_after_mock_is_keyed_by_user():
    entry = _user_risk_entry()
    assert entry["by"] == "user"
    assert {k.lower() for k in entry["cases"]} == set(USER_RISK_IDENTIFIERS)


def test_user_risk_identifiers_are_the_ones_the_scenario_shows():
    payload = _payloads()
    ids = {u["userPrincipalName"]: u["id"] for u in payload["/identityProtection/riskyUsers"]}
    assert ids[INCIDENT_USER] == INCIDENT_USER_ID
    assert ids[LOOKALIKE_ADMIN] == LOOKALIKE_ADMIN_ID
    text = (SCENARIOS / USER_RISK_AFTER).read_text()
    assert LOOKALIKE_ADMIN_ID in text.split("get_user_risk:")[0]  # shown by other mocks


@pytest.mark.parametrize("identifier", sorted(USER_RISK_IDENTIFIERS))
async def test_user_risk_after_case_is_what_the_tool_returns_for_that_input(identifier):
    want = await run_tool("get_user_risk", user=identifier)
    have = [
        Finding.model_validate(m).model_dump()
        for m in _user_risk_entry()["cases"][identifier]
    ]
    assert have == want
    assert want[0]["title"] == f"At risk: {USER_RISK_IDENTIFIERS[identifier]}"


async def test_user_risk_after_default_is_what_the_tool_returns_for_an_unusable_input():
    want = await run_tool("get_user_risk", user=DEFAULT_INPUT)
    assert want[0]["title"] == (
        "Cannot look up 'that value': give a sign-in name (name@domain) or an object id"
    )
    have = [Finding.model_validate(m).model_dump() for m in _user_risk_entry()["default"]]
    assert have == want


async def test_user_risk_incident_answer_is_in_the_leading_finding():
    got = await run_tool("get_user_risk", user=INCIDENT_USER)
    ev = {e["key"]: e["value"] for e in got[0]["evidence"]}
    assert (ev["part"], ev["risk_state"], ev["active_detections"]) == ("summary", "atRisk", "3")
    assert len(got) == 4  # the summary and the user's three detections


def test_user_risk_after_scenario_keeps_the_before_question_and_adds_a_tool_path():
    from evals.agentic import coverage

    after = load_scenario(SCENARIOS / USER_RISK_AFTER)
    before = load_scenario(SCENARIOS / USER_RISK)
    for key in ("skill", "task", "goal_keywords", "attribution", "facts"):
        assert after[key] == before[key], key
    called = {"get_incident", "get_user_risk", "get_sensor", "query_telemetry",
              "get_weak_techniques"}
    assert coverage(after, called) == 1.0
    assert coverage(before, called) < 1.0
    # the old paths stay: a run that calls both tools is still fully covered
    assert coverage(after, called | {"list_risky_users"}) == 1.0
    own = {"list_risky_users", "list_risk_detections", "get_user_risk"}
    assert {k: v for k, v in after["mocks"].items() if k not in own} == {
        k: v for k, v in before["mocks"].items() if k not in own}


def test_privileged_and_conditional_after_scenarios_keep_the_before_question():
    for after_name, before_name in ((PRIVILEGED_AFTER, PRIVILEGED),
                                    (CONDITIONAL_AFTER, CONDITIONAL)):
        after = load_scenario(SCENARIOS / after_name)
        before = load_scenario(SCENARIOS / before_name)
        for key in ("skill", "task", "goal_keywords", "facts", "required_tools_any"):
            assert after[key] == before[key], (after_name, key)


@pytest.mark.parametrize("scenario", [USER_RISK, PRIVILEGED, CONDITIONAL,
                                      USER_RISK_AFTER, PRIVILEGED_AFTER, CONDITIONAL_AFTER])
def test_scenario_loads_and_validates_its_facts(scenario):
    loaded = load_scenario(SCENARIOS / scenario)
    assert loaded["facts"]
    assert loaded["skill"]
    assert loaded["goal_keywords"]
    assert loaded["required_tools_any"]


def test_user_risk_incident_user_is_not_in_the_list_and_the_lookalike_is():
    mock = _mock(USER_RISK, "list_risky_users")
    rows = [m for m in mock if _evidence(m, "part") != "note"]
    names = {m["entity"]["name"] for m in rows}
    assert len(rows) == 25
    assert INCIDENT_USER not in names
    assert LOOKALIKE_ADMIN in names
    notes = [m for m in mock if _evidence(m, "part") == "note"]
    assert len(notes) == 1 and _evidence(notes[0], "shown") == "25"
    # The payload really holds 40 at-risk users, the incident's the 31st newest.
    users = _payloads()["/identityProtection/riskyUsers"]
    newest_first = sorted(users, key=lambda u: u["riskLastUpdatedDateTime"], reverse=True)
    assert len(newest_first) == 40
    assert newest_first[30]["userPrincipalName"] == INCIDENT_USER
    # Neither does a detection for the incident's user fall in the 25 shown.
    detections = _mock(USER_RISK, "list_risk_detections")
    assert INCIDENT_USER not in {
        m["entity"]["name"] for m in detections if _evidence(m, "part") != "note"
    }
    # The incident the scenario inherits names this account.
    inherited = load_scenario(SCENARIOS / USER_RISK)["mocks"]["get_incident"]["cases"]["4410"]
    assert any(INCIDENT_USER == _evidence(f, "accounts") for f in inherited)


def test_user_risk_copy_matches_its_parent_outside_the_entra_mocks():
    child = load_scenario(SCENARIOS / USER_RISK)
    parent = load_scenario(SCENARIOS / "triage-incident-cross-platform-rich.yaml")
    own = {"list_risky_users", "list_risk_detections", "get_user_risk"}
    # `required_tools_any` is not compared: the parent gained the get_user_risk paths, and
    # this frozen copy keeps the paths it was measured with (2026-12-06, skills at 9f3d98f).
    for key in ("skill", "task", "goal_keywords", "attribution", "allowed_derived"):
        assert child[key] == parent[key], key
    assert {k: v for k, v in child["mocks"].items() if k not in own} == {
        k: v for k, v in parent["mocks"].items() if k not in own}
    # the parent has a get_user_risk mock now; this frozen copy never had one
    assert set(child["mocks"]) == set(parent["mocks"]) - {"get_user_risk"}


def test_privileged_mock_is_25_rows_and_a_note():
    mock = _mock(PRIVILEGED, "list_privileged_role_assignments")
    rows = [m for m in mock if _evidence(m, "part") != "note"]
    notes = [m for m in mock if _evidence(m, "part") == "note"]
    assert len(rows) == 25 and len(notes) == 1
    assert _evidence(notes[0], "shown") == "25"
    assert _evidence(notes[0], "total") is None
    # The payload holds what the facts expect, counting distinct principals.
    p = _payloads()
    roles = {d["id"]: d["displayName"] for d in p["/roleManagement/directory/roleDefinitions"]}
    assigned = p["/roleManagement/directory/roleAssignments"]
    ga = {
        a["principalId"] for a in assigned
        if roles[a["roleDefinitionId"]] == "Global Administrator"
    }
    assert len(ga) == 31
    critical = {
        "Global Administrator", "Privileged Role Administrator",
        "Privileged Authentication Administrator", "Security Administrator",
        "Application Administrator", "Cloud Application Administrator",
    }
    per_principal: dict[str, set[str]] = {}
    for a in assigned:
        if roles[a["roleDefinitionId"]] in critical:
            per_principal.setdefault(a["principalId"], set()).add(roles[a["roleDefinitionId"]])
    assert sum(1 for r in per_principal.values() if len(r) == 2) == 4
    assert all(len(r) <= 2 for r in per_principal.values())
    assert any(a["principal"]["@odata.type"].endswith("group") for a in assigned
               if roles[a["roleDefinitionId"]] == "Global Administrator")
    assert len(p["/roleManagement/directory/roleEligibilitySchedules"]) == 3
    # Today's tool cannot show all 31 in its page.
    shown_ga = [m for m in rows if _evidence(m, "role") == "Global Administrator"]
    assert 0 < len(shown_ga) < 31


async def test_new_privileged_tool_summary_gives_the_facts_the_after_scenario_asks_for():
    from f0_sectools_core.paging import is_row

    findings = await list_privileged_role_assignments(FakeGraph(_payloads()))  # type: ignore[arg-type]
    head = findings[0]
    assert not is_row(head)
    ev = {e.key: e.value for e in head.evidence}
    assert ev["holders_global_administrator"] == "31"
    assert ev["multi_role_principals"] == "4"
    assert ev["eligible_assignments"] == "3"
    assert ev["group_holders"] == "1"
    assert ev["assignments_total"] == "45"


async def test_new_conditional_access_tool_gives_the_facts_the_after_scenario_asks_for():
    from f0_sectools_core.paging import is_row

    findings = await list_conditional_access_policies(FakeGraph(_payloads()))  # type: ignore[arg-type]
    head = findings[0]
    assert not is_row(head)
    ev = {e.key: e.value for e in head.evidence}
    assert ev["policies_total"] == "9"
    assert ev["enabled_mfa_all_users"] == "1"
    assert ev["enabled_blocking_legacy_auth"] == "0"
    baseline = [f for f in findings[1:] if f.entity and f.entity.name == "Baseline 03"]
    assert len(baseline) == 1
    row = {e.key: e.value for e in baseline[0].evidence}
    assert (row["state"], row["requires_mfa"], row["all_users"]) == ("enabled", "true", "true")


def test_conditional_access_mock_says_nothing_of_grant_controls():
    mock = _mock(CONDITIONAL, "list_conditional_access_policies")
    assert len(mock) == 9
    for m in mock:
        assert {e["key"] for e in m["evidence"]} == {"state"}
        text = json.dumps(m).lower()
        for word in ("mfa", "grant", "builtincontrols", "block", "authenticationstrength"):
            # a policy name may say it; nothing the tool adds may
            assert word not in text.replace(m["entity"]["name"].lower(), "")
    # The payload holds the answer: one enabled MFA policy covering all users, and no
    # enabled policy that blocks the legacy client app types.
    policies = _payloads()["/identity/conditionalAccess/policies"]
    mfa_all = [
        p for p in policies
        if p["state"] == "enabled"
        and "mfa" in (p["grantControls"] or {}).get("builtInControls", [])
        and "All" in p["conditions"]["users"]["includeUsers"]
    ]
    assert [p["displayName"] for p in mfa_all] == ["Baseline 03"]
    legacy = {"exchangeActiveSync", "other"}
    blockers = [
        p for p in policies
        if p["state"] == "enabled"
        and "block" in (p["grantControls"] or {}).get("builtInControls", [])
        and legacy <= set(p["conditions"]["clientAppTypes"])
    ]
    assert blockers == []


# ---- the two published triage scenarios answer get_user_risk -----------------------------

TRIAGE_SKILL = "cross-platform/triage-incident-cross-platform"
TRIAGE_RICH = "triage-incident-cross-platform-rich.yaml"
TRIAGE_SIMPLE = "triage-incident-cross-platform.yaml"
_TOOL_EVENT = re.compile(r"Risk detection: (.+) \((.+)\)")
_ANSWER_TITLES = (
    "At risk: ", "No active risk: ", "No Entra user ", "No risk record for ", "Cannot look up ",
)


def _entra_rows(scenario: str, tool: str) -> list[dict]:
    mocks = load_scenario(SCENARIOS / scenario)["mocks"][tool]
    return [m for m in mocks if _evidence(m, "part") != "note"]


def graph_payloads_from_mocks(scenario: str) -> dict[str, Any]:
    """A fake Graph holding exactly the risky users and detections the scenario's own
    `list_risky_users` / `list_risk_detections` mocks show: same user, id, level, state."""
    users = []
    for m in _entra_rows(scenario, "list_risky_users"):
        ent = m["entity"]
        upn = next(x for x in (ent.get("name"), ent["id"]) if x and "@" in x)
        users.append({
            "id": ent["id"], "userPrincipalName": upn,
            "riskLevel": _evidence(m, "risk_level") or m["severity"],
            # the list tool returns active users only, so a mock that names no state is at risk
            "riskState": _evidence(m, "risk_state") or "atRisk",
            # a time the mock does not show is left out, not invented
            **({"riskLastUpdatedDateTime": m["observed_at"]} if m.get("observed_at") else {}),
        })
    detections = []
    for i, m in enumerate(_entra_rows(scenario, "list_risk_detections")):
        found = _TOOL_EVENT.fullmatch(m["title"])
        event = found.group(1) if found else m["title"]
        ent = m.get("entity") or {}
        owner = next(
            (u for u in users if u["id"] == ent.get("id") or u["userPrincipalName"] in m["title"]),
            None,
        )
        assert owner, f"{scenario}: detection {m['title']!r} names no risky user"
        when = _evidence(m, "detected_at") or m.get("observed_at")
        detections.append({
            "id": f"det-{i}", "riskEventType": event, "riskLevel": m["severity"],
            "riskState": _evidence(m, "risk_state") or "atRisk", "userId": owner["id"],
            "userPrincipalName": owner["userPrincipalName"],
            **({"detectedDateTime": when} if when else {}),
        })
    return {
        "/identityProtection/riskyUsers": users,
        "/identityProtection/riskDetections": detections,
        "/users": [{"id": u["id"], "userPrincipalName": u["userPrincipalName"]} for u in users],
    }


def triage_identifiers(scenario: str) -> list[str]:
    """Every identifier of every account the scenario's other mocks show: sign-in name, id."""
    return sorted({
        value for u in graph_payloads_from_mocks(scenario)["/identityProtection/riskyUsers"]
        for value in (u["userPrincipalName"], u["id"])
    })


def _triage_entry(scenario: str) -> dict:
    entry = load_scenario(SCENARIOS / scenario)["mocks"]["get_user_risk"]
    assert isinstance(entry, dict)
    return entry


@pytest.mark.parametrize("scenario", [TRIAGE_RICH, TRIAGE_SIMPLE])
def test_triage_scenario_get_user_risk_is_keyed_by_every_identifier_it_shows(scenario):
    entry = _triage_entry(scenario)
    assert entry["by"] == "user"
    assert {k.lower() for k in entry["cases"]} == {i.lower() for i in triage_identifiers(scenario)}


@pytest.mark.parametrize("scenario", [TRIAGE_RICH, TRIAGE_SIMPLE])
async def test_triage_scenario_get_user_risk_cases_are_what_the_tool_returns(scenario):
    payloads = graph_payloads_from_mocks(scenario)
    cases = {k.lower(): v for k, v in _triage_entry(scenario)["cases"].items()}
    for identifier in triage_identifiers(scenario):
        want = await run_tool("get_user_risk", payloads, user=identifier)
        have = [Finding.model_validate(m).model_dump() for m in cases[identifier.lower()]]
        assert have == want, (scenario, identifier)
        assert want[0]["title"].startswith("At risk: ")
    want = await run_tool("get_user_risk", payloads, user=DEFAULT_INPUT)
    have = [Finding.model_validate(m).model_dump() for m in _triage_entry(scenario)["default"]]
    assert have == want and want[0]["title"].startswith("Cannot look up 'that value'")


@pytest.mark.parametrize("scenario", [TRIAGE_RICH, TRIAGE_SIMPLE])
def test_triage_scenario_get_user_risk_case_matches_its_own_risky_user_mock(scenario):
    rows = _entra_rows(scenario, "list_risky_users")
    for ident, findings in _triage_entry(scenario)["cases"].items():
        head = findings[0]
        match = [
            m for m in rows
            if ident.lower() in (m["entity"]["id"].lower(), (m["entity"].get("name") or "").lower())
        ]
        assert match, ident
        assert head["entity"]["id"] == match[0]["entity"]["id"]
        assert head["severity"] == match[0]["severity"]


def test_every_triage_scenario_with_entra_mocks_answers_get_user_risk_in_the_tools_shape():
    # The frozen "before" copy is excluded: it was measured before get_user_risk existed.
    checked = []
    for path in sorted(SCENARIOS.glob("*.yaml")):
        if path.name.endswith("-before.yaml"):
            continue
        scenario = load_scenario(path)
        if scenario.get("skill") != TRIAGE_SKILL or "list_risky_users" not in scenario["mocks"]:
            continue
        checked.append(path.name)
        entry = scenario["mocks"].get("get_user_risk")
        assert isinstance(entry, dict), f"{path.name} has no get_user_risk mock"
        for answer in [*entry["cases"].values(), entry["default"]]:
            assert _evidence(answer[0], "part") == "summary", path.name
            assert answer[0]["title"].startswith(_ANSWER_TITLES), (path.name, answer[0]["title"])
    assert {TRIAGE_RICH, TRIAGE_SIMPLE, USER_RISK_AFTER} <= set(checked)


@pytest.mark.parametrize("scenario", [TRIAGE_RICH, TRIAGE_SIMPLE])
def test_a_run_with_get_user_risk_and_no_list_risky_users_is_fully_covered(scenario):
    from evals.agentic import coverage

    loaded = load_scenario(SCENARIOS / scenario)
    called = {"list_incidents", "list_alerts", "get_incident", "get_user_risk", "get_sensor",
              "query_telemetry", "get_weak_techniques"}
    assert coverage(loaded, called) == 1.0
    # the old paths stay
    assert coverage(loaded, (called - {"get_user_risk"}) | {"list_risky_users"}) == 1.0


# --- identity depth: MFA coverage, directory changes, sign-ins -----------------
#
# Three scenarios over one invented payload (payloads/entra-identity-depth.json), each
# mock what the real tool returns over it, each with an answer the page cannot give.

IDENTITY_PAYLOADS = SCENARIOS / "payloads" / "entra-identity-depth.json"
MFA_SCENARIO = "entra-mfa-coverage.yaml"
CHANGES_SCENARIO = "entra-directory-changes.yaml"
SIGN_INS_SCENARIO = "entra-sign-ins.yaml"
SIGN_INS_URL = "https://graph.microsoft.com/beta/auditLogs/signIns"
SPRAYED_USER = "n.okafor@corp.example"


def _identity() -> dict[str, Any]:
    result = json.loads(IDENTITY_PAYLOADS.read_text())
    assert isinstance(result, dict)
    return result


def _expect(scenario: str, key: str) -> int:
    value = load_scenario(SCENARIOS / scenario)["facts"][key]["expect"]
    assert isinstance(value, int)
    return value


def _summary(mock: list[dict]) -> dict:
    assert _evidence(mock[0], "part") == "summary"
    return mock[0]


def _page(mock: list[dict]) -> list[dict]:
    return [m for m in mock if _evidence(m, "part") not in ("summary", "note")]


IDENTITY_CASES = [
    (MFA_SCENARIO, "get_mfa_registration", {}),
    (MFA_SCENARIO, "list_directory_changes", {"category": "roles"}),
    (CHANGES_SCENARIO, "get_mfa_registration", {}),
    (CHANGES_SCENARIO, "list_directory_changes", {"category": "roles"}),
    (SIGN_INS_SCENARIO, "list_risky_users", {}),
    (SIGN_INS_SCENARIO, "list_risk_detections", {}),
]


def _loaded_mock(scenario: str, tool: str) -> list[dict]:
    """A mock as the harness sees it, `extends` resolved."""
    mocks = load_scenario(SCENARIOS / scenario)["mocks"][tool]
    assert isinstance(mocks, list)
    return mocks


@pytest.mark.parametrize("scenario,tool,kwargs", IDENTITY_CASES)
async def test_identity_mocks_are_what_the_tools_return_today(scenario, tool, kwargs):
    want = await run_tool(tool, _identity(), **kwargs)
    have = [Finding.model_validate(m).model_dump() for m in _loaded_mock(scenario, tool)]
    assert have == want


@pytest.mark.parametrize("scenario", [MFA_SCENARIO, CHANGES_SCENARIO])
def test_identity_privileged_scenarios_carry_the_role_assignment_mock(scenario):
    # The skill calls list_privileged_role_assignments first; its mock is the one the
    # privileged-access scenario already proves against payloads/entra-wave1.json.
    assert _loaded_mock(scenario, "list_privileged_role_assignments") == _mock(
        PRIVILEGED_AFTER, "list_privileged_role_assignments")


def test_changes_scenario_takes_its_mocks_from_the_mfa_scenario():
    raw = yaml.safe_load((SCENARIOS / CHANGES_SCENARIO).read_text())
    assert raw["extends"] == MFA_SCENARIO.removesuffix(".yaml") and "mocks" not in raw
    assert raw["facts"].keys() == {"ROLE_ADDS", "ROLE_CHANGES"}


@pytest.mark.parametrize("scenario", [MFA_SCENARIO, CHANGES_SCENARIO, SIGN_INS_SCENARIO])
def test_identity_scenarios_load_and_validate_their_facts(scenario):
    loaded = load_scenario(SCENARIOS / scenario)
    assert loaded["facts"] and loaded["skill"] and loaded["goal_keywords"]
    assert loaded["required_tools_any"]
    assert all(f["type"] == "number" for f in loaded["facts"].values())


def _keyed(scenario: str, tool: str) -> dict:
    entry = yaml.safe_load((SCENARIOS / scenario).read_text())["mocks"][tool]
    assert isinstance(entry, dict) and entry["by"] == "user"
    return entry


def _risky_identifiers() -> list[str]:
    users = _identity()["/identityProtection/riskyUsers"]
    return sorted([u["userPrincipalName"] for u in users] + [u["id"] for u in users])


@pytest.mark.parametrize("tool", ["list_sign_ins", "get_user_risk"])
async def test_identity_keyed_mocks_answer_for_every_risky_user_they_show(tool):
    entry = _keyed(SIGN_INS_SCENARIO, tool)
    assert sorted(entry["cases"]) == _risky_identifiers()
    for identifier, mock in entry["cases"].items():
        want = await run_tool(tool, _identity(), user=identifier)
        assert [Finding.model_validate(m).model_dump() for m in mock] == want, identifier


async def test_identity_keyed_mock_defaults():
    # list_sign_ins with no user: the tenant-wide read. get_user_risk: an unusable input.
    want = await run_tool("list_sign_ins", _identity())
    have = _keyed(SIGN_INS_SCENARIO, "list_sign_ins")["default"]
    assert [Finding.model_validate(m).model_dump() for m in have] == want
    want = await run_tool("get_user_risk", _identity(), user=DEFAULT_INPUT)
    have = _keyed(SIGN_INS_SCENARIO, "get_user_risk")["default"]
    assert [Finding.model_validate(m).model_dump() for m in have] == want


def test_mfa_scenario_page_cannot_answer_how_many_administrators():
    mock = _loaded_mock(MFA_SCENARIO, "get_mfa_registration")
    want = _expect(MFA_SCENARIO, "ADMINS_NO_MFA")
    assert _evidence(_summary(mock), "admins_not_mfa_capable") == str(want)
    assert _evidence(_summary(mock), "members_mfa_capable") == str(
        _expect(MFA_SCENARIO, "MEMBERS_CAN_MFA"))
    assert 0 < len(_page(mock)) < want  # counting the rows gives the wrong number
    assert _evidence(mock[-1], "part") == "note" and _evidence(mock[-1], "total") == str(want)
    # and the payload itself holds that many, with guests kept out of the members
    details = _identity()["/reports/authenticationMethods/userRegistrationDetails"]
    assert sum(1 for u in details if u["isAdmin"] and not u["isMfaCapable"]) == want
    assert any(u["userType"] == "guest" and not u["isMfaCapable"] for u in details)
    assert all(_evidence(m, "user_type") == "member" for m in _page(mock))


def test_changes_scenario_page_cannot_answer_how_many_role_additions():
    mock = _loaded_mock(CHANGES_SCENARIO, "list_directory_changes")
    want = _expect(CHANGES_SCENARIO, "ROLE_ADDS")
    head = _summary(mock)
    assert _evidence(head, "sensitive_1") == f"Add member to role: {want}"
    assert _evidence(head, "changes_read") == str(_expect(CHANGES_SCENARIO, "ROLE_CHANGES"))
    shown = [m for m in _page(mock) if _evidence(m, "operation") == "Add member to role"]
    assert 0 < len(shown) < want  # the page is full of them and still short
    times = sorted(_evidence(m, "time") or "" for m in _page(mock))
    audits = _identity()["/auditLogs/directoryAudits"]
    older = [a for a in audits if a["activityDisplayName"] == "Add member to role"
             and a["activityDateTime"] < times[0]]
    assert older  # some additions are older than anything the page shows
    # records the platform returns for the category filter and the tool must drop
    assert any(a["category"] == "ResourceManagement" and a["loggedByService"] != "PIM"
               for a in audits)


def test_sign_ins_scenario_page_cannot_answer_failures_or_countries():
    mock = _keyed(SIGN_INS_SCENARIO, "list_sign_ins")["cases"][SPRAYED_USER]
    head = _summary(mock)
    failed, countries = (_expect(SIGN_INS_SCENARIO, k) for k in ("FAILED", "COUNTRIES"))
    assert _evidence(head, "failed") == str(failed)
    assert _evidence(head, "distinct_countries") == str(countries)
    page = _page(mock)
    assert 0 < sum(_evidence(m, "outcome") == "failed" for m in page) < failed
    assert len({_evidence(m, "country") for m in page}) < countries
    # the user is the one the risk tools name as highest risk
    risky = _loaded_mock(SIGN_INS_SCENARIO, "list_risky_users")
    assert risky[0]["entity"]["name"] == SPRAYED_USER and risky[0]["severity"] == "high"
    # other people's and non-interactive sign-ins are in the payload and not in the answer
    log = _identity()[SIGN_INS_URL]
    assert any(r["userPrincipalName"] != SPRAYED_USER for r in log)
    assert any("nonInteractiveUser" in r["signInEventTypes"] for r in log)
    assert all(m["entity"]["name"] == SPRAYED_USER for m in page)


# --- cryptography inventory: certificates, OpenSSL copies, operating systems, TLS hosts ----
#
# One scenario over one invented payload (payloads/cryptography-inventory.json): the rows
# each of the Defender tool's five fixed queries returns, and the outputs document of each of
# the Tenable tool's seven plugins. Each answer is in a summary and not in the rows shown.

CRYPTO_SCENARIO = "cross-platform-cryptography-inventory.yaml"
CRYPTO_INVENTORY_CASES = [
    ("certificates", {"view": "certificates"}),
    ("libraries", {"view": "libraries"}),
    ("platforms", {"view": "platforms"}),
]


def _crypto() -> dict[str, Any]:
    result = json.loads(CRYPTO_PAYLOADS.read_text())
    assert isinstance(result, dict)
    return result


def _crypto_mock(tool: str, view: str | None = None) -> list[dict]:
    entry = load_scenario(SCENARIOS / CRYPTO_SCENARIO)["mocks"][tool]
    if view is None:
        assert isinstance(entry, list)
        return entry
    assert isinstance(entry, dict) and entry["by"] == "view"
    return entry["cases"][view]


@pytest.mark.parametrize("view,kwargs", CRYPTO_INVENTORY_CASES)
async def test_crypto_inventory_mocks_are_what_the_tool_returns_today(view, kwargs):
    want = await run_tool("get_cryptography_inventory", **kwargs)
    have = [Finding.model_validate(m).model_dump()
            for m in _crypto_mock("get_cryptography_inventory", view)]
    assert have == want


async def test_crypto_exposure_mock_is_what_the_tool_returns_today():
    want = await run_tool("get_cryptography_exposure")
    have = [Finding.model_validate(m).model_dump()
            for m in _crypto_mock("get_cryptography_exposure")]
    assert have == want


def test_crypto_inventory_mock_is_keyed_by_view_and_has_the_three_views():
    entry = yaml.safe_load((SCENARIOS / CRYPTO_SCENARIO).read_text())["mocks"][
        "get_cryptography_inventory"]
    assert entry["by"] == "view" and sorted(entry["cases"]) == [
        "certificates", "libraries", "platforms"]


def test_crypto_scenario_loads_and_validates_its_facts():
    loaded = load_scenario(SCENARIOS / CRYPTO_SCENARIO)
    assert loaded["skill"] == "cross-platform/cryptography-inventory"
    assert loaded["task"] == (
        "Where do we stand on cryptography for post-quantum planning? Give me the numbers.")
    assert loaded["facts"].keys() == {"ISSUED_WEAK", "OPENSSL_1X", "TLS12_NO_13"}
    assert all(f["type"] == "number" for f in loaded["facts"].values())
    # both tools are required: with `required_tools_any` one tool alone would score full coverage
    assert "required_tools_any" not in loaded
    assert loaded["required_tools"] == ["get_cryptography_inventory", "get_cryptography_exposure"]
    from evals.agentic import coverage

    assert coverage(loaded, {"get_cryptography_inventory", "get_cryptography_exposure"}) == 1.0
    assert coverage(loaded, {"get_cryptography_inventory"}) == 0.5
    assert coverage(loaded, {"get_cryptography_exposure"}) == 0.5
    assert loaded["goal_keywords"]


def test_crypto_issuer_page_cannot_answer_how_many_issued_certificates_are_weak():
    mock = _crypto_mock("get_cryptography_inventory", "certificates")
    want = _expect(CRYPTO_SCENARIO, "ISSUED_WEAK")
    assert _evidence(_summary(mock), "issued_weak") == str(want)
    rows = _page(mock)
    assert len(rows) == 25
    shown = sum(int(_evidence(m, "weak") or "0") for m in rows)
    assert 0 < shown < want  # adding up the rows gives the wrong number
    note = mock[-1]
    assert _evidence(note, "part") == "note"
    # the payload holds 40 issuers; 25 are shown
    issuers = {g["Issuer"] for g in _crypto()["defender"]["cert_groups"] if g["Issuer"]}
    assert len(issuers) == 40


def test_crypto_located_openssl_devices_are_fewer_than_those_holding_a_1x_copy():
    mock = _crypto_mock("get_cryptography_inventory", "libraries")
    want = _expect(CRYPTO_SCENARIO, "OPENSSL_1X")
    head = _summary(mock)
    assert _evidence(head, "devices_with_1x") == str(want)
    located = int(_evidence(head, "devices_with_1x_located") or "0")
    assert 0 < located < want  # the files query reaches fewer devices than the inventory
    assert all(int(_evidence(m, "devices") or "0") < want for m in _page(mock))


def test_crypto_no_tls_host_row_states_how_many_offer_1_2_without_1_3():
    mock = _crypto_mock("get_cryptography_exposure")
    want = _expect(CRYPTO_SCENARIO, "TLS12_NO_13")
    head = _summary(mock)
    assert _evidence(head, "tls12_without_tls13") == str(want)
    rows = _page(mock)
    assert rows and all(_evidence(m, "tls12_without_tls13") is None for m in rows)
    # counting what the rows say, or subtracting the two TLS lines, gives other numbers
    t12 = int((_evidence(head, "check_3") or "").rsplit(": ", 1)[1])
    t13 = int((_evidence(head, "check_4") or "").rsplit(": ", 1)[1])
    assert t12 - t13 != want
    assert sum(_evidence(m, "offers_tls13") == "no" for m in rows) != want
