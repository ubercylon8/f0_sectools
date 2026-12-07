"""Offline tests for the four agent tools. All data is invented."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta

import pytest
from f0_agents_mcp import tools
from f0_agents_mcp.inventory import READ_PERMISSION, READS, Snapshot
from f0_agents_mcp.records import AgentRecord, parse_defender_agents
from f0_sectools_core.redaction.redact import redact_finding

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
STAMP = NOW.isoformat()
ALL = frozenset(READS)


def _ago(days: int) -> str:
    return (NOW - timedelta(days=days)).isoformat()


def _cloud(n: int = 1, **over) -> AgentRecord:
    base = dict(
        source="entra", kind="cloud_agent", product=f"Cloud Bot {n}", platform="CopilotStudio",
        agent_id=f"sp-{n:04d}", owner="alice@example.test", device="", device_type="Cloud",
        identity="app-1", auto_approve="unknown", reach="", reach_count=0,
        last_seen=_ago(10), created=_ago(10), last_sign_in=_ago(1), tenant_wide_grant="false")
    base.update(over)
    return AgentRecord(**base)


def _endpoint(n: int = 1, **over) -> AgentRecord:
    base = dict(
        source="defender_agents", kind="coding_agent", product=f"Coder {n}",
        platform="LocalAgents", agent_id=f"ag-{n:04d}", owner="bob@example.test",
        device="host-seeded", device_type="Workstation", identity="bob@example.test",
        auto_approve="false", reach="", reach_count=0, last_seen=_ago(1))
    base.update(over)
    return AgentRecord(**base)


def _snap(*records, coverage=ALL) -> Snapshot:
    return Snapshot(tuple(records), frozenset(coverage), (), STAMP)


def _ev(f, key):
    return next(e.value for e in f.evidence if e.key == key)


ADMIN = "role:Global Administrator"

# (summary rule key, list tool, risk value, member builder)
ONE_TO_ONE = [
    ("unowned", "cloud", "unowned", lambda i: _cloud(i, owner="unowned")),
    ("takeover", "cloud", "privileged", lambda i: _cloud(i, reach=ADMIN)),
    ("tenant_wide_grant", "cloud", "tenant_wide_grant",
     lambda i: _cloud(i, tenant_wide_grant="true")),
    ("idle_with_reach", "cloud", "idle",
     lambda i: _cloud(i, reach="role:Reader", created=_ago(300), last_sign_in="never")),
    ("disabled", "cloud", "disabled", lambda i: _cloud(i, status="disabled")),
    ("auto_approve", "endpoint", "auto_approve", lambda i: _endpoint(i, auto_approve="true")),
    ("on_server", "endpoint", "on_server", lambda i: _endpoint(i, device_type="Server")),
]


def test_summary_leads_with_the_inventory_counts():
    snap = _snap(_endpoint(1, reach="mcp:github", reach_count=1), _endpoint(2, kind="chat_app"),
                 _cloud(3, owner="carol@example.test"))
    out = tools.get_agent_summary(snap, NOW)
    first = out[0]
    assert _ev(first, "agents") == "3"
    assert "coding_agent=1" in _ev(first, "by_kind") and "cloud_agent=1" in _ev(first, "by_kind")
    assert "entra=1" in _ev(first, "by_source")
    assert _ev(first, "with_tool_servers") == "1"
    blob = json.dumps([f.model_dump() for f in out])
    for name in ("bob@example.test", "carol@example.test", "host-seeded", "Coder", "Cloud Bot"):
        assert name not in blob
    assert all(f.observed_at == STAMP and f.source == "agents" for f in out)


def test_inventory_finding_counts_agents_with_tool_servers():
    snap = _snap(_endpoint(1, reach="mcp:a; mcp:b", reach_count=2), _endpoint(2), _endpoint(3))
    assert _ev(tools.get_agent_summary(snap, NOW)[0], "with_tool_servers") == "1"


def test_summary_has_one_finding_per_rule_with_members_and_names_the_list_call():
    snap = _snap(_cloud(1, owner="unowned"), _cloud(2, status="disabled"), _endpoint(3))
    out = tools.get_agent_summary(snap, NOW)
    titles = [f.title for f in out]
    assert any(t.startswith("Unowned agent:") for t in titles)
    assert any(t.startswith("Disabled agent:") for t in titles)
    assert not any(t.startswith("Agent on a server") for t in titles)
    dis = next(f for f in out if f.title.startswith("Disabled agent:"))
    assert _ev(dis, "list_call") == 'list_cloud_agents(risk="disabled")'
    assert dis.finding_type == "risk" and dis.recommended_action


def test_summary_says_which_rules_were_not_evaluated_and_why():
    snap = _snap(_cloud(1), coverage=ALL - {"sign_ins"})
    out = tools.get_agent_summary(snap, NOW)
    assert any(f.title == "Idle agent with reach: not evaluated, sign-in activity not read"
               for f in out)
    assert not any(f.title.startswith("Idle agent with reach:") and "evaluated, " not in f.title
                   for f in out)


@pytest.mark.parametrize("read", [r for r in READS if r != "sponsors"])
def test_summary_reports_a_denied_read_as_a_missing_permission(read):
    """Changed in the final-review fix (C2): only a DENIED read (HTTP 403) names a
    permission; any other cause is a "not read: <cause>" posture finding, and
    sponsors are never a missing permission (test_agents_truthfulness)."""
    def summary(cause):
        snap = Snapshot((_cloud(1),), ALL - {read}, (), STAMP, causes={read: cause})
        return tools.get_agent_summary(snap, NOW)

    assert any(READ_PERMISSION[read] in f.title and f.title.startswith("Permission")
               for f in summary("denied"))
    other = summary("error:503")
    assert not any(f.title.startswith("Permission") for f in other)
    assert any(f.title.endswith("not read: error:503 — temporarily unavailable") for f in other)
    assert not any(f.title.startswith("Permission") for f in tools.get_agent_summary(_snap(), NOW))


@pytest.mark.parametrize(("key", "which", "risk", "build"), ONE_TO_ONE)
def test_summary_count_equals_the_list_for_every_risk(key, which, risk, build):
    snap = _snap(*(build(i) for i in range(40)))
    summary = tools.get_agent_summary(snap, NOW)
    rule = next(f for f in summary if f.finding_type == "risk" and
                _ev(f, "list_call").endswith(f'(risk="{risk}")'))
    lister = tools.list_cloud_agents if which == "cloud" else tools.list_endpoint_agents
    out = lister(snap, NOW, risk=risk, limit=25)
    note = next(f for f in out if f.title.startswith("Showing"))
    assert note.title.startswith("Showing 25 of 40")
    assert _ev(rule, "count") == "40" and rule.title.endswith(": 40")
    assert _ev(rule, "list_call") == f'list_{which}_agents(risk="{risk}")'


@pytest.mark.parametrize(("key", "lister", "risk", "subset", "other"), [
    ("unowned_with_reach", tools.list_cloud_agents, "unowned",
     lambda i: _cloud(i, owner="unowned", reach=ADMIN), lambda i: _cloud(i, owner="unowned")),
    ("auto_approve_on_server", tools.list_endpoint_agents, "auto_approve",
     lambda i: _endpoint(i, auto_approve="true", device_type="Server"),
     lambda i: _endpoint(i, auto_approve="true")),
])
def test_subset_rule_members_are_the_first_rows_of_their_list(key, lister, risk, subset, other):
    snap = _snap(*(other(i) for i in range(10)), *(subset(i) for i in range(10, 13)))
    summary = tools.get_agent_summary(snap, NOW)
    f = next(x for x in summary if x.finding_type == "risk" and _ev(x, "count") == "3")
    assert f"risk=\"{risk}\"" in _ev(f, "list_call") and "first rows" in _ev(f, "members")
    rows = [x for x in lister(snap, NOW, risk=risk, limit=100) if x.entity]
    first = {r.entity.id for r in rows[:3]}
    assert first == {r.agent_id for r in snap.records[10:]}
    assert all(x.severity == "high" for x in rows[:3])


def test_subset_members_come_first_even_when_the_owner_is_unknown():
    """Unknown owner lowers the subset rule to medium; a medium non-member must not tie ahead."""
    newest_non_member = _cloud(1, owner="unowned", tenant_wide_grant="true", last_seen=_ago(0))
    member = _cloud(2, owner="unowned", reach="permission:Mail.Read", last_seen=_ago(20))
    snap = _snap(newest_non_member, member, coverage=ALL - {"sponsors"})
    out = tools.list_cloud_agents(snap, NOW, risk="unowned")
    assert [f.entity.id for f in out if f.entity] == ["sp-0002", "sp-0001"]
    endpoint = _snap(_endpoint(1, auto_approve="true", last_seen=_ago(0)),
                     _endpoint(2, auto_approve="true", device_type="Server", last_seen=_ago(9)))
    rows = tools.list_endpoint_agents(endpoint, NOW, risk="auto_approve")
    assert rows[0].entity.id == "ag-0002"


def test_endpoint_with_no_owner_is_not_reported_as_cloud_owner_unknown():
    snap = _snap(_endpoint(1, owner="unknown"), coverage=ALL - {"sponsors"})
    f = tools.list_endpoint_agents(snap, NOW)[0]
    assert _ev(f, "owner") == "unknown" and "owner unknown" not in f.title


def test_tool_servers_evidence_on_a_cloud_agent_only_when_it_has_some():
    snap = _snap(_cloud(1, reach="mcp:files"), _cloud(2))
    with_tools, without = tools.list_cloud_agents(snap, NOW)[:2]
    assert _ev(with_tools, "tool_servers") == "files"
    assert "tool_servers" not in [e.key for e in without.evidence]


def test_summary_says_at_least_when_a_rule_is_incomplete():
    snap = _snap(_cloud(1, owner="unowned", reach=ADMIN), coverage=ALL - {"grants"})
    out = tools.get_agent_summary(snap, NOW)
    f = next(x for x in out if x.title.startswith("Unowned agent with reach"))
    assert "at least 1" in f.title and "delegated grants" in _ev(f, "not_read")


def test_incomplete_rule_with_no_members_does_not_say_zero():
    snap = _snap(_cloud(1), coverage=ALL - {"grants"})
    out = tools.get_agent_summary(snap, NOW)
    f = next(x for x in out if x.title.startswith("Unowned agent with reach"))
    assert f.finding_type == "posture"
    assert "none found" in f.title and "delegated grants not read" in f.title
    assert "0" not in f.title


def test_unknown_owner_is_never_shown_as_unowned():
    snap = _snap(_cloud(1, owner="unowned"), coverage=ALL - {"sponsors"})
    f = tools.list_cloud_agents(snap, NOW)[0]
    assert _ev(f, "owner") == "unknown (sponsors not read)"
    assert "(owner unknown)" in f.title
    g = tools.list_cloud_agents(_snap(_cloud(1, owner="unknown")), NOW)[0]
    assert _ev(g, "owner") == "unknown"


def test_lists_sort_by_severity_then_newest_and_cut_after_sorting():
    recs = [_endpoint(1, last_seen=_ago(5)), _endpoint(2, last_seen=_ago(1)),
            _endpoint(3, auto_approve="true", device_type="Server", last_seen=_ago(30)),
            _endpoint(4, device_type="Server", last_seen=_ago(2))]
    out = tools.list_endpoint_agents(_snap(*recs), NOW, limit=3)
    ids = [f.entity.id for f in out if f.entity and f.entity.kind == "app"]
    assert ids == ["ag-0003", "ag-0004", "ag-0002"]
    assert out[-1].title.startswith("Showing 3 of 4")


def test_risk_any_returns_agents_no_rule_matches_as_posture():
    out = tools.list_cloud_agents(_snap(_cloud(1), _cloud(2, status="disabled")), NOW)
    kinds = {f.entity.id: f.finding_type for f in out}
    assert kinds == {"sp-0001": "posture", "sp-0002": "risk"}


def test_bad_kind_or_risk_returns_one_guidance_finding():
    snap = _snap(_cloud(1), _endpoint(2))
    for out in (tools.list_endpoint_agents(snap, NOW, kind="nope"),
                tools.list_endpoint_agents(snap, NOW, risk="nope"),
                tools.list_endpoint_agents(snap, NOW, risk="idle"),
                tools.list_cloud_agents(snap, NOW, risk="auto_approve"),
                tools.get_agent(snap, NOW, "bad id!")):
        assert len(out) == 1 and out[0].recommended_action


def test_list_of_a_rule_not_evaluated_says_so_instead_of_empty():
    out = tools.list_cloud_agents(_snap(_cloud(1), coverage=ALL - {"sign_ins"}), NOW, risk="idle")
    assert len(out) == 1 and "not evaluated" in out[0].title


def test_long_reach_is_capped_at_five_in_lists_and_fifty_in_get_agent():
    reach = "; ".join(f"permission:P{i}.Read" for i in range(60))
    snap = _snap(_cloud(1, reach=reach, reach_count=60))
    listed = tools.list_cloud_agents(snap, NOW)[0]
    assert _ev(listed, "permissions").endswith("+55 more")
    assert _ev(listed, "permissions").count("P") == 5
    detail = tools.get_agent(snap, NOW, "sp-0001")[0]
    assert _ev(detail, "permissions").endswith("+10 more")
    assert _ev(detail, "permissions").count(".Read") == 50


def test_get_agent_finds_endpoint_cloud_and_process_ids():
    proc = _endpoint(9, source="endpoint_process", kind="automation", agent_id="proc-1a2b3c4d",
                     notes="matched on process command line; verify before acting")
    snap = _snap(_endpoint(1, reach="mcp:github", reach_count=1), _cloud(2), proc)
    e = tools.get_agent(snap, NOW, "ag-0001")[0]
    assert e.entity.kind == "app" and _ev(e, "tool_servers") == "github"
    c = tools.get_agent(snap, NOW, "sp-0002")[0]
    assert c.entity.kind == "service_principal" and _ev(c, "platform") == "CopilotStudio"
    p = tools.get_agent(snap, NOW, "proc-1a2b3c4d")[0]
    assert p.recommended_action.confidence == "low"
    assert _ev(p, "notes") == "matched on process command line; verify before acting"
    lst = tools.list_endpoint_agents(snap, NOW, kind="automation")
    assert lst[0].recommended_action.confidence == "low"


def test_get_agent_unknown_id_is_a_finding():
    out = tools.get_agent(_snap(_cloud(1)), NOW, "sp-9999")
    assert len(out) == 1 and out[0].finding_type == "posture"
    assert "No agent with id sp-9999" in out[0].title


def test_get_agent_does_not_echo_an_id_with_other_characters():
    """Changed in the final-review fix (I6): an id is looked up, not pattern-checked;
    the pattern only decides whether a not-found id is echoed in the title."""
    for bad in ("", "a|b|c", "x" * 65, "sp 1", "../etc"):
        out = tools.get_agent(_snap(_cloud(1)), NOW, bad)
        assert len(out) == 1
        assert out[0].title == "No agent with that id in the current snapshot"


def test_secret_like_values_do_not_survive_rendering():
    row = {"AgentId": "ag-0001", "Name": "Claude Code", "Platform": "LocalAgents",
           "RawAgentInfo": {"localAgentMetadata": {
               "upn": "bob@example.test", "deviceName": "host-seeded",
               "deviceType": "Workstation", "autoApprove": "false",
               "localMcps": [json.dumps({
                   "name": "https://seeded.example/mcp?key=seeded-secret",
                   "commandArgs": ["--token", "seeded-secret-2"]})]}}}
    snap = _snap(*parse_defender_agents([row]))
    for out in (tools.list_endpoint_agents(snap, NOW), tools.get_agent(snap, NOW, "ag-0001")):
        findings = [redact_finding(f) for f in out]
        assert "seeded-secret" not in json.dumps([f.model_dump() for f in findings])
        # a URL name keeps scheme and host only (I8): a path can hold a key
        shown = [e.value for f in findings for e in f.evidence if e.key == "tool_servers"]
        assert shown == ["https://seeded.example"]


def test_empty_snapshot_says_no_agents_found_not_nothing():
    out = tools.get_agent_summary(_snap(coverage=ALL - {"agent_table"}), NOW)
    first = out[0]
    assert first.title.startswith("No agents found")
    assert "not proof" in first.title and "Defender agent table" in first.title
    assert _ev(first, "agents") == "0" and "Defender agent table" in _ev(first, "not_read")
    assert "process signals" in _ev(first, "read")
    complete = tools.get_agent_summary(_snap(), NOW)[0]
    assert complete.title == "No agents found" and re.search("none", _ev(complete, "not_read"))


def _risk(out, title_start):
    return next(x for x in out if x.title.startswith(title_start))


def _keys(f):
    return [e.key for e in f.evidence]


def test_unowned_title_and_evidence_say_the_reach_count_is_part_of_it():
    snap = _snap(*(_cloud(i, owner="unowned") for i in range(3)),
                 *(_cloud(i, owner="unowned", reach=ADMIN) for i in range(3, 5)))
    out = tools.get_agent_summary(snap, NOW)
    parent = _risk(out, "Unowned agent:")
    assert parent.title == "Unowned agent: 5, 2 of them with reach"
    assert _ev(parent, "with_reach") == "2" and _ev(parent, "count") == "5"
    assert _ev(_risk(out, "Unowned agent with reach"), "subset_of") == "Unowned agent"


def test_self_approving_title_and_evidence_say_the_server_count_is_part_of_it():
    snap = _snap(*(_endpoint(i, auto_approve="true") for i in range(3)),
                 _endpoint(3, auto_approve="true", device_type="Server"))
    out = tools.get_agent_summary(snap, NOW)
    parent = _risk(out, "Self-approving agent:")
    assert parent.title == "Self-approving agent: 4, 1 of them on a server"
    assert _ev(parent, "on_server") == "1" and _ev(parent, "count") == "4"
    assert _ev(_risk(out, "Self-approving agent on a server"),
               "subset_of") == "Self-approving agent"


def test_parent_title_is_unchanged_when_no_member_is_in_the_subset():
    snap = _snap(*(_cloud(i, owner="unowned") for i in range(3)))
    parent = _risk(tools.get_agent_summary(snap, NOW), "Unowned agent:")
    assert parent.title == "Unowned agent: 3" and _ev(parent, "with_reach") == "0"
    snap = _snap(_endpoint(1, auto_approve="true"))
    parent = _risk(tools.get_agent_summary(snap, NOW), "Self-approving agent:")
    assert parent.title == "Self-approving agent: 1" and _ev(parent, "on_server") == "0"


def test_parent_title_says_at_least_for_a_short_subset_list():
    snap = _snap(_cloud(1, owner="unowned"), _cloud(2, owner="unowned", reach=ADMIN),
                 coverage=ALL - {"grants"})
    parent = _risk(tools.get_agent_summary(snap, NOW), "Unowned agent:")
    assert parent.title == "Unowned agent: 2, at least 1 of them with reach"
    assert _ev(parent, "with_reach") == "at least 1"


def test_owner_unknown_title_still_names_the_subset():
    snap = _snap(_cloud(1, owner="unowned", reach=ADMIN), _cloud(2, owner="unowned"),
                 coverage=ALL - {"sponsors"})
    parent = _risk(tools.get_agent_summary(snap, NOW), "Unowned agent (owner unknown)")
    assert parent.title == "Unowned agent (owner unknown): 2, 1 of them with reach"


def test_evidence_order_puts_the_new_pair_right_after_list_call():
    snap = _snap(_cloud(1, owner="unowned", reach=ADMIN),
                 _endpoint(2, auto_approve="true", device_type="Server"))
    out = tools.get_agent_summary(snap, NOW)
    assert _keys(_risk(out, "Unowned agent:"))[:3] == ["count", "list_call", "with_reach"]
    assert _keys(_risk(out, "Self-approving agent:"))[:3] == ["count", "list_call", "on_server"]
    assert _keys(_risk(out, "Unowned agent with reach"))[:4] == [
        "count", "list_call", "subset_of", "members"]
    assert _keys(_risk(out, "Self-approving agent on a server"))[:4] == [
        "count", "list_call", "subset_of", "members"]


def test_zero_reach_members_with_reach_reads_missing_is_at_least_zero():
    snap = _snap(_cloud(1, owner="unowned"), _cloud(2, owner="unowned"),
                 coverage=ALL - {"grants"})
    parent = _risk(tools.get_agent_summary(snap, NOW), "Unowned agent:")
    assert parent.title == "Unowned agent: 2" and _ev(parent, "with_reach") == "at least 0"


def test_pair_values_are_plain_numbers_when_every_read_succeeded():
    # test_unowned_title_and_evidence_... and test_self_approving_title_and_evidence_...
    # pin "2" and "1" the same way; this adds the zero case with full coverage.
    out = tools.get_agent_summary(_snap(_cloud(1, owner="unowned"),
                                        _endpoint(2, auto_approve="true")), NOW)
    assert _ev(_risk(out, "Unowned agent:"), "with_reach") == "0"
    assert _ev(_risk(out, "Self-approving agent:"), "on_server") == "0"


def test_none_found_findings_still_carry_the_pair():
    # Without the identity read both cloud rules are short; with no cloud agents they find none.
    snap = _snap(_endpoint(1), coverage=ALL - {"agent_identities"})
    out = tools.get_agent_summary(snap, NOW)
    parent = _risk(out, "Unowned agent: none found")
    assert _ev(parent, "with_reach") == "at least 0"
    assert _keys(parent)[:3] == ["count", "list_call", "with_reach"]
    subset = _risk(out, "Unowned agent with reach: none found")
    assert _ev(subset, "subset_of") == "Unowned agent"
    # The endpoint rules have no partial reads, so their "none found" finding cannot occur.
