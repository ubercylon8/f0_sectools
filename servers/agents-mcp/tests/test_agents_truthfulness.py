"""Output truthfulness when reads fail: the final review's C1, C2, I1, I2, I3, I7 and minors.

Every snapshot here is invented. Each test pins a case the review reproduced on
85c5329, where the tools printed a clean or exact result after a failed read.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from f0_agents_mcp import collect, inventory, rules, tools
from f0_agents_mcp.inventory import READS, Snapshot, merge_agent_table
from f0_agents_mcp.records import AgentRecord, parse_defender_agents, parse_entra_agents
from f0_sectools_core.auth.graph import GraphError

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
ALL = frozenset(READS)


def _ago(days: int) -> str:
    return (NOW - timedelta(days=days)).isoformat()


def _cloud(i: int = 1, owner: str = "unowned", reach: str = "", **kw) -> AgentRecord:
    base = dict(source="entra", kind="cloud_agent", product=f"agent-{i}", platform="CopilotStudio",
                agent_id=f"sp-{i:04d}", owner=owner, device="", device_type="Cloud",
                identity=f"app-{i}", auto_approve="unknown", reach=reach, reach_count=0,
                last_seen="2026-01-01T00:00:00Z", created="2026-01-01T00:00:00Z",
                last_sign_in="never", tenant_wide_grant="false")
    base.update(kw)
    return AgentRecord(**base)


def _proc(**kw) -> AgentRecord:
    base = dict(source="endpoint_process", kind="automation", product="n8n", platform="Endpoint",
                agent_id="proc-00000001", owner="svc", device="host-1", device_type="Server",
                identity="svc", auto_approve="unknown", reach="", reach_count=0,
                last_seen="2026-12-01T00:00:00Z")
    base.update(kw)
    return AgentRecord(**base)


def _endpoint(i: int = 1, **kw) -> AgentRecord:
    base = dict(source="defender_agents", kind="coding_agent", product=f"Coder {i}",
                platform="LocalAgents", agent_id=f"ag-{i:04d}", owner="bob@example.test",
                device="host-seeded", device_type="Workstation", identity="bob@example.test",
                auto_approve="false", reach="", reach_count=0, last_seen=_ago(1))
    base.update(kw)
    return AgentRecord(**base)


def _snap(*records, coverage=ALL, causes=None) -> Snapshot:
    cov = frozenset(coverage)
    if causes is None:
        causes = {r: "error:503" for r in READS if r not in cov}
    return Snapshot(tuple(records), cov, (), NOW.isoformat(), causes=causes)


def _ev(f):
    return {e.key: e.value for e in f.evidence}


def _titles(findings):
    return [f.title for f in findings]


_TABLE_ROW = {"AgentId": "ag-1", "Name": "Sales helper", "Platform": "CopilotStudio",
              "EntraAgentId": "11111111-1111-1111-1111-111111111111",
              "RawAgentInfo": json.dumps({"mcpServers": [{"name": "crm"}]})}


# --- C1: a list never looks clean after a failed base read ---------------------
def test_c1_every_read_failed_lists_say_no_agents_to_list():
    empty = _snap(coverage=frozenset())
    cloud = tools.list_cloud_agents(empty, NOW)
    assert len(cloud) == 1 and cloud[0].title.startswith("No agents to list: ")
    assert "service principals" in cloud[0].title and "not read" in cloud[0].title
    assert not any("No agents matched" in t for t in _titles(cloud))
    for out in (tools.list_endpoint_agents(empty, NOW),
                tools.list_endpoint_agents(empty, NOW, risk="has_tool_servers")):
        assert len(out) == 1
        assert out[0].title.startswith("No agents to list: Defender agent table")
        assert "error:503" in _ev(out[0])["not_read"]


def test_c1_process_signals_failed_automation_list_is_not_clean():
    no_procs = _snap(coverage=ALL - {"process_signals"})
    out = tools.list_endpoint_agents(no_procs, NOW, kind="automation")
    assert _titles(out) == ["No agents to list: process signals not read"]
    assert _ev(out[0])["not_read"] == "process signals: error:503"
    assert out[0].recommended_action is not None
    # a kind the process query never produces is not affected
    coder = tools.list_endpoint_agents(no_procs, NOW, kind="coding_agent")
    assert _titles(coder) == ["No agents matched kind=coding_agent, risk=any"]


def test_c1_entra_failed_cloud_list_says_it_may_be_short():
    rows = merge_agent_table(parse_defender_agents([_TABLE_ROW]), [])
    only_table = _snap(*rows, coverage={"agent_table", "process_signals"})
    out = tools.list_cloud_agents(only_table, NOW)
    assert out[0].title == "Sales helper"
    assert out[-1].title.startswith("This list may be short: service principals")
    assert "service principals: error:503" in _ev(out[-1])["not_read"]


def test_c1_only_agent_identities_missing_names_them():
    out = tools.list_cloud_agents(_snap(_cloud(1, owner="a@x.example"),
                                        coverage=ALL - {"agent_identities"}), NOW)
    assert out[-1].title == "This list may be short: agent identities not read"


def test_c1_full_coverage_adds_nothing():
    out = tools.list_cloud_agents(_snap(_cloud(1, owner="a@x.example")), NOW)
    assert len(out) == 1
    assert _titles(tools.list_endpoint_agents(_snap(), NOW)) == [
        "No agents matched kind=all, risk=any"]


# --- C2: the summary reports each unread input by its cause --------------------
def test_c2_default_configuration_never_recommends_the_write_permission():
    default = _snap(_cloud(1, owner="a@x.example"), coverage=ALL - {"sponsors"},
                    causes={"sponsors": "denied"})
    out = tools.get_agent_summary(default, NOW)
    blob = json.dumps([f.model_dump() for f in out])
    assert "AgentIdentity.ReadWrite.All" not in blob
    assert not any(t.startswith("Permission") for t in _titles(out))
    sponsors = [f for f in out if f.title == "Sponsors not read"]
    assert len(sponsors) == 1
    f = sponsors[0]
    assert f.severity == "info" and f.finding_type == "posture"
    assert f.recommended_action is None or "grant" not in f.recommended_action.summary.lower()
    text = " ".join(e.value for e in f.evidence).lower()
    assert "write" in text and "owner unknown" in text


@pytest.mark.parametrize("cause", ["denied", "error:503", "not_attempted"])
def test_c2_sponsors_are_one_fixed_finding_whatever_the_cause(cause):
    out = tools.get_agent_summary(_snap(coverage=ALL - {"sponsors"},
                                        causes={"sponsors": cause}), NOW)
    assert _titles(out).count("Sponsors not read") == 1
    assert not any("sponsors" in t.lower() for t in _titles(out) if t != "Sponsors not read")


def test_c2_permission_missing_only_for_denied_and_once_per_permission():
    cov = ALL - {"principals", "app_permissions", "owners", "grants"}
    causes = {"principals": "denied", "app_permissions": "denied", "owners": "denied",
              "grants": "error:503"}
    out = tools.get_agent_summary(_snap(coverage=cov, causes=causes), NOW)
    perms = [t for t in _titles(out) if t.startswith("Permission")]
    assert perms == ["Permission 'Application.Read.All' not granted — "
                     "service principals, application permissions, owners unavailable"]
    assert "delegated grants not read: error:503 — temporarily unavailable" in _titles(out)
    assert not any("DelegatedPermissionGrant" in t for t in _titles(out))


def test_c2_error_and_not_attempted_are_posture_findings_with_a_retry():
    cov = ALL - {"principals", "agent_identities", "roles"}
    causes = {"principals": "error:TimeoutError", "agent_identities": "not_attempted",
              "roles": "not_attempted"}
    out = tools.get_agent_summary(_snap(coverage=cov, causes=causes), NOW)
    err = next(f for f in out if f.title.startswith("service principals not read"))
    assert err.title == "service principals not read: error:TimeoutError — temporarily unavailable"
    assert "retry" in err.recommended_action.summary.lower()
    na = next(f for f in out if "not_attempted" in f.title)
    assert na.title == ("agent identities, directory roles not read: not_attempted — "
                        "temporarily unavailable")
    assert "depends on" in na.recommended_action.summary
    assert not any(t.startswith("Permission") for t in _titles(out))


async def test_c2_a_503_on_one_read_is_not_a_missing_permission():
    class Fake:
        async def post(self, path, body):
            return {"results": []}

        async def get_all(self, path, params=None):
            if path == "/servicePrincipals":
                return [{"id": "sp-1", "appId": "app-1", "displayName": "Bot",
                         "tags": ["power-virtual-agents-1"]}]
            if path == "/oauth2PermissionGrants":
                raise GraphError(503, "transient seeded-body-text")
            return []

        async def get(self, path, params=None):
            return {"value": []}

        async def batch_get(self, urls, *, concurrency=4):
            return [(200, {"value": []}) for _ in urls]

    snap = await inventory.collect_snapshot(Fake(), now=NOW)
    assert snap.causes["grants"] == "error:503"
    assert "seeded-body-text" not in json.dumps(list(snap.notes))
    titles = _titles(tools.get_agent_summary(snap, NOW))
    assert "delegated grants not read: error:503 — temporarily unavailable" in titles
    assert not any("DelegatedPermissionGrant" in t for t in titles)


def test_c2_cause_names_only_a_status_or_a_class():
    assert collect.cause_of(GraphError(403, "x")) == "denied"
    assert collect.cause_of(GraphError(503, "seeded-secret")) == "error:503"
    assert collect.cause_of(AttributeError("seeded-secret")) == "error:AttributeError"
    assert collect.cause_of(TimeoutError()) == "error:TimeoutError"


async def test_c2_a_base_read_failure_marks_the_rest_not_attempted():
    class Fake:
        async def post(self, path, body):
            return {"results": []}

        async def get_all(self, path, params=None):
            raise GraphError(403, "denied seeded-body")

        async def get(self, path, params=None):
            raise GraphError(403, "denied seeded-body")

        async def batch_get(self, urls, *, concurrency=4):
            raise GraphError(403, "denied seeded-body")

    snap = await inventory.collect_snapshot(Fake(), now=NOW)
    assert snap.causes["principals"] == "denied"
    for read in ("agent_identities", "roles", "app_permissions", "owners", "sponsors",
                 "grants", "agent_users", "sign_ins"):
        assert snap.causes[read] == "not_attempted", read
    assert set(snap.causes) == ALL - snap.coverage
    assert "seeded-body" not in " ".join(snap.notes)


def test_snapshot_causes_are_immutable():
    snap = _snap(coverage=ALL - {"grants"}, causes={"grants": "denied"})
    with pytest.raises(TypeError):
        snap.causes["grants"] = "error:1"  # type: ignore[index]
    assert snap.cause("grants") == "denied"


# --- I1: the unowned headline carries the owner-unknown lowering ---------------
def test_i1_all_members_owner_unknown_lowers_the_summary_finding():
    s = _snap(_cloud(1, reach="role:Global Administrator"), _cloud(2, reach="permission:Mail.Read"),
              _cloud(3, owner="a@x.example"), coverage=ALL - {"sponsors"},
              causes={"sponsors": "denied"})
    out = tools.get_agent_summary(s, NOW)
    f = next(x for x in out if x.title.startswith("Unowned agent with reach"))
    assert f.title == "Unowned agent with reach (owner unknown): 2"
    assert f.severity == "medium"
    assert _ev(f)["owner_unknown"] == "2" and _ev(f)["count"] == "2"
    plain = next(x for x in out if x.title.startswith("Unowned agent (owner unknown)"))
    assert plain.severity == "low" and _ev(plain)["count"] == "2"


def test_i1_mixed_members_keep_the_plain_title_and_the_highest_severity():
    s = _snap(_cloud(1, reach="role:Reader"), _cloud(2, owner="unknown", reach="role:Reader"))
    f = next(x for x in tools.get_agent_summary(s, NOW)
             if x.title.startswith("Unowned agent with reach"))
    assert f.title == "Unowned agent with reach: 2"
    assert f.severity == "high" and _ev(f)["owner_unknown"] == "1"


def test_i1_owner_unknown_evidence_only_on_the_unowned_rules():
    s = _snap(_cloud(1, owner="a@x.example", status="disabled"))
    f = next(x for x in tools.get_agent_summary(s, NOW) if x.title.startswith("Disabled"))
    assert "owner_unknown" not in _ev(f)


# --- I2: exact counts only when every input was read ---------------------------
def test_i2_agent_identities_unread_makes_every_cloud_rule_at_least():
    cov = ALL - {"agent_identities"}
    for rule in rules.RULES:
        if rule.applies_to == "cloud" and rules.evaluable(rule, cov):
            assert rule in rules.incomplete(cov), rule.key
    s = _snap(_cloud(1, reach="role:Global Administrator"), coverage=cov)
    titles = _titles(tools.get_agent_summary(s, NOW))
    assert "Agent can take over the tenant: at least 1" in titles
    assert any(t.startswith("Unowned agent: at least 1") for t in titles)


def test_i2_on_server_is_at_least_without_process_signals():
    assert "on_server" in [r.key for r in rules.incomplete(ALL - {"process_signals"})]
    s = _snap(_endpoint(1, device_type="Server"), coverage=ALL - {"process_signals"})
    assert "Agent on a server: at least 1" in _titles(tools.get_agent_summary(s, NOW))


def test_i2_on_server_is_evaluated_from_process_rows_when_the_table_failed():
    s = _snap(_proc(), coverage=ALL - {"agent_table"})
    titles = _titles(tools.get_agent_summary(s, NOW))
    assert "Agent on a server: at least 1" in titles
    listed = tools.list_endpoint_agents(s, NOW, risk="on_server")
    assert listed[0].entity.id == "proc-00000001"
    neither = ALL - {"agent_table", "process_signals"}
    assert "on_server" in [r.key for r in rules.not_evaluated(neither)]
    assert any(t.startswith("Agent on a server: not evaluated")
               for t in _titles(tools.get_agent_summary(_snap(coverage=neither), NOW)))


# --- I3: per-agent evidence never states what was not read ---------------------
def test_i3_grants_unread_shows_delegated_not_read():
    s = _snap(_cloud(1, owner="a@x.example", tenant_wide_grant="unknown"),
              coverage=ALL - {"grants", "agent_users"})
    assert _ev(tools.list_cloud_agents(s, NOW)[0])["delegated"] == "not read"
    s = _snap(_cloud(1, owner="a@x.example"), coverage=ALL - {"roles", "app_permissions"})
    ev = _ev(tools.list_cloud_agents(s, NOW)[0])
    assert ev["roles"] == "not read" and ev["permissions"] == "not read"
    full = _ev(tools.list_cloud_agents(_snap(_cloud(1, owner="a@x.example")), NOW)[0])
    assert full["roles"] == full["permissions"] == full["delegated"] == "none"


def test_i3_defender_only_cloud_row_claims_nothing_it_did_not_read():
    rows = merge_agent_table(parse_defender_agents([_TABLE_ROW]), [])
    s = _snap(*rows, coverage={"agent_table", "process_signals"})
    f = tools.list_cloud_agents(s, NOW)[0]
    ev = _ev(f)
    assert ev["status"] == "unknown"
    assert ev["roles"] == ev["permissions"] == ev["delegated"] == "unknown"
    assert ev["notes"] == "Entra not read"
    assert f.entity.kind == "app"  # Minor 8
    full = _ev(tools.list_cloud_agents(_snap(*rows), NOW)[0])
    assert full["notes"] == "no Entra identity found"
    partial = _ev(tools.list_cloud_agents(_snap(*rows, coverage=ALL - {"agent_identities"}),
                                          NOW)[0])
    assert "agent identities not read" in partial["notes"]


def test_i3_agent_without_an_app_id_has_no_sign_in_reading():
    sps = [{"id": "sp-1", "displayName": "No app", "tags": ["AgenticApp"]},
           {"id": "sp-2", "appId": "app-2", "displayName": "App", "tags": ["AgenticApp"]}]
    no_app, with_app = parse_entra_agents(sps, {}, {}, {}, last_sign_in_by_app={})
    assert no_app.last_sign_in == ""
    assert with_app.last_sign_in == "never"


# --- I7: the truncation hint names the real arguments --------------------------
def test_i7_more_available_hint_names_real_arguments():
    s = _snap(*(_cloud(i, owner="a@x.example") for i in range(30)))
    last = tools.list_cloud_agents(s, NOW)[-1]
    assert last.recommended_action.summary == "Narrow with risk, or raise limit (max 100)."
    e = _snap(*(_endpoint(i) for i in range(30)))
    last = tools.list_endpoint_agents(e, NOW)[-1]
    assert last.recommended_action.summary == ("Narrow with risk (or kind), or raise limit "
                                               "(max 100).")


# --- Minors --------------------------------------------------------------------
def test_minor1_tool_server_count_matches_the_list_it_points_at():
    s = _snap(_cloud(1, owner="a@x.example", reach="mcp:crm"), _endpoint(2, reach="mcp:a"))
    ev = _ev(tools.get_agent_summary(s, NOW)[0])
    assert ev["with_tool_servers"] == "1" and ev["cloud_with_tool_servers"] == "1"
    listed = tools.list_endpoint_agents(s, NOW, risk="has_tool_servers")
    assert [f.entity.id for f in listed if f.entity] == ["ag-0002"]
    only_endpoint = _ev(tools.get_agent_summary(_snap(_endpoint(2, reach="mcp:a")), NOW)[0])
    assert "cloud_with_tool_servers" not in only_endpoint


def test_minor2_inventory_counts_agents_in_both_lists():
    cloud = _cloud(1, owner="a@x.example", agent_id="11111111-1111-1111-1111-111111111111")
    raw = {"localAgentMetadata": {"deviceName": "host-seeded"}}
    rows = parse_defender_agents([{**_TABLE_ROW, "RawAgentInfo": raw}])
    s = _snap(*merge_agent_table(rows, [cloud]))
    ev = _ev(tools.get_agent_summary(s, NOW)[0])
    assert ev["agents"] == "2" and ev["in_both_lists"] == "1"


def test_minor3_on_server_counts_process_leads():
    s = _snap(_endpoint(1, device_type="Server"), _proc())
    f = next(x for x in tools.get_agent_summary(s, NOW) if x.title.startswith("Agent on a server"))
    assert _ev(f)["count"] == "2" and _ev(f)["from_process_signals"] == "1"


def test_minor7_created_date_note_is_not_rendered():
    [rec] = parse_entra_agents([{"id": "sp-1", "appId": "a", "displayName": "B",
                                 "tags": ["AgenticApp"]}], {}, {}, {"sp-1": ["o@x.example"]},
                               last_sign_in_by_app={})
    f = tools.list_cloud_agents(_snap(rec), NOW)[0]
    assert "created date shown" not in json.dumps(f.model_dump())


def test_minor9_owner_without_a_name_is_not_an_owner_and_owner_is_capped():
    # An object with neither name nor id is not an owner. One with an id and no name
    # is (see test_collect: Graph hides names the app may not read).
    assert collect._people({"value": [{"displayName": None}, {}]}) == []
    many = [f"person-{i}@x.example" for i in range(40)]
    from f0_agents_mcp.records import accountable_party
    owner = accountable_party(many, [])
    assert len(owner) <= 300 and "more" in owner
    assert accountable_party([], []) == "unowned"


def test_minor15_one_agent_is_singular():
    assert tools.get_agent_summary(_snap(_cloud(1, owner="a@x.example")), NOW)[0].title == (
        "1 agent in the inventory")
