"""Offline tests for the risk rules. All data is invented."""
from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from f0_agents_mcp import rules
from f0_agents_mcp.inventory import READS
from f0_agents_mcp.records import AgentRecord
from f0_sectools_core.schema.findings import Severity

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
ALL = frozenset(READS)


def _ago(days: int) -> str:
    return (NOW - timedelta(days=days)).isoformat()


def _cloud(**over) -> AgentRecord:
    base = dict(
        source="entra", kind="cloud_agent", product="Invoice Bot", platform="CopilotStudio",
        agent_id="sp-1", owner="alice@example.test", device="", device_type="Cloud",
        identity="app-1", auto_approve="unknown", reach="", reach_count=0,
        last_seen=_ago(10), created=_ago(10), last_sign_in=_ago(1),
        tenant_wide_grant="false")
    base.update(over)
    return AgentRecord(**base)


def _endpoint(**over) -> AgentRecord:
    base = dict(
        source="defender_agents", kind="coding_agent", product="Test Coder",
        platform="LocalAgents", agent_id="ag-1", owner="bob@example.test",
        device="host-1", device_type="Workstation", identity="bob@example.test",
        auto_approve="false", reach="mcp:github", reach_count=1, last_seen=_ago(1))
    base.update(over)
    return AgentRecord(**base)


def _keys(record, coverage=ALL):
    return [r.key for r in rules.matched(record, coverage, NOW)]


def test_rules_are_the_nine_rows_in_order():
    assert [r.key for r in rules.RULES] == [
        "unowned_with_reach", "takeover", "auto_approve_on_server", "unowned",
        "tenant_wide_grant", "auto_approve", "on_server", "idle_with_reach", "disabled"]
    assert [r.severity for r in rules.RULES] == [
        Severity.high, Severity.high, Severity.high, Severity.medium, Severity.medium,
        Severity.medium, Severity.medium, Severity.medium, Severity.info]


def test_takeover_lists_are_the_agreed_ones():
    assert rules.TAKEOVER_ROLES == frozenset({
        "Global Administrator", "Privileged Role Administrator",
        "Privileged Authentication Administrator", "Security Administrator",
        "Conditional Access Administrator", "Hybrid Identity Administrator",
        "Application Administrator", "Cloud Application Administrator"})
    assert rules.TAKEOVER_PERMISSIONS == frozenset({
        "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
        "Application.ReadWrite.All", "Domain.ReadWrite.All"})
    assert rules.IDLE_DAYS == 90


# --- unowned_with_reach -------------------------------------------------------
def test_unowned_with_reach_matches_with_a_role():
    r = _cloud(owner="unowned", reach="role:Reports Reader", reach_count=1)
    assert "unowned_with_reach" in _keys(r) and "unowned" in _keys(r)


def test_unowned_with_reach_not_for_owned_or_mcp_only_reach():
    assert "unowned_with_reach" not in _keys(_cloud(reach="role:X", reach_count=1))
    only_mcp = _cloud(owner="unowned", reach="mcp:github", reach_count=1)
    assert "unowned_with_reach" not in _keys(only_mcp)
    assert "unowned" in _keys(only_mcp)


# --- takeover -----------------------------------------------------------------
def test_takeover_matches_role_permission_and_agent_user_role():
    assert "takeover" in _keys(_cloud(reach="role:Global Administrator"))
    assert "takeover" in _keys(_cloud(reach="permission:Domain.ReadWrite.All"))
    assert "takeover" in _keys(_cloud(reach="delegated:User.Read; role:Security Administrator"))


def test_role_on_the_agents_user_account_counts_as_held_by_the_agent():
    r = _cloud(reach="agent-user; agent-user-role:Global Administrator")
    assert "takeover" in _keys(r)


def test_takeover_not_for_ordinary_reach():
    assert "takeover" not in _keys(_cloud(reach="role:Reports Reader; permission:User.Read.All"))
    # a delegated scope sharing a listed permission's name is not an application permission
    assert "takeover" not in _keys(_cloud(reach="delegated:Domain.ReadWrite.All"))
    assert "takeover" not in _keys(_cloud(reach="role:Global Administrators"))


# --- auto_approve_on_server / auto_approve / on_server ------------------------
def test_auto_approve_on_server():
    r = _endpoint(auto_approve="true", device_type="Server")
    assert _keys(r) == ["auto_approve_on_server", "auto_approve", "on_server"]
    assert rules.severity_of(r, ALL, NOW) == Severity.high


def test_auto_approve_alone_and_server_alone_are_medium():
    a = _endpoint(auto_approve="true")
    assert _keys(a) == ["auto_approve"]
    s = _endpoint(device_type="Server")
    assert _keys(s) == ["on_server"]
    assert rules.severity_of(s, ALL, NOW) == Severity.medium


def test_endpoint_rules_do_not_match_unknown_or_false():
    assert _keys(_endpoint(auto_approve="unknown")) == []
    assert _keys(_endpoint(auto_approve="false", device_type="Workstation")) == []


# --- unowned ------------------------------------------------------------------
def test_unowned_matches_without_reach():
    r = _cloud(owner="unowned")
    assert _keys(r) == ["unowned"]
    assert rules.owner_state(r, ALL) == "unowned"


def test_sponsor_counts_as_owner():
    r = _cloud(owner="sponsor:carol@example.test")
    assert _keys(r) == [] and rules.owner_state(r, ALL) == "owned"


# --- tenant_wide_grant --------------------------------------------------------
def test_tenant_wide_grant():
    assert _keys(_cloud(tenant_wide_grant="true")) == ["tenant_wide_grant"]
    assert _keys(_cloud(tenant_wide_grant="false")) == []
    assert _keys(_cloud(tenant_wide_grant="unknown")) == []


# --- idle ---------------------------------------------------------------------
def test_idle_needs_both_an_old_creation_and_no_recent_sign_in():
    reach = dict(reach="role:Reports Reader", reach_count=1)
    old_quiet = _cloud(created=_ago(100), last_sign_in=_ago(91), **reach)
    assert "idle_with_reach" in _keys(old_quiet)
    new_never = _cloud(created=_ago(30), last_sign_in="never", **reach)
    assert "idle_with_reach" not in _keys(new_never)
    old_never = _cloud(created=_ago(100), last_sign_in="never", **reach)
    assert "idle_with_reach" in _keys(old_never)


def test_idle_boundary_is_more_than_ninety_days():
    reach = dict(reach="permission:User.Read.All", reach_count=1)
    assert "idle_with_reach" not in _keys(_cloud(created=_ago(200), last_sign_in=_ago(90), **reach))
    assert "idle_with_reach" in _keys(_cloud(created=_ago(200), last_sign_in=_ago(91), **reach))
    assert "idle_with_reach" not in _keys(_cloud(created=_ago(90), last_sign_in="never", **reach))
    assert "idle_with_reach" in _keys(_cloud(created=_ago(91), last_sign_in="never", **reach))


def test_idle_needs_reach_and_mcp_is_not_reach():
    quiet = dict(created=_ago(200), last_sign_in="never")
    assert "idle_with_reach" not in _keys(_cloud(**quiet))
    assert "idle_with_reach" not in _keys(_cloud(reach="mcp:github", reach_count=1, **quiet))


def test_idle_does_not_match_unparseable_or_unread_times():
    reach = dict(reach="role:X", reach_count=1)
    assert "idle_with_reach" not in _keys(_cloud(created="garbage", last_sign_in="never", **reach))
    bad_sign_in = _cloud(created=_ago(200), last_sign_in="garbage", **reach)
    assert "idle_with_reach" not in _keys(bad_sign_in)
    assert "idle_with_reach" not in _keys(_cloud(created=_ago(200), last_sign_in="", **reach))
    assert "idle_with_reach" not in _keys(_cloud(created="", last_sign_in="never", **reach))


def test_idle_handles_z_suffix_and_naive_times():
    reach = dict(reach="role:X", reach_count=1)
    r = _cloud(created="2026-01-01T00:00:00Z", last_sign_in="2026-01-02T00:00:00", **reach)
    assert "idle_with_reach" in _keys(r)


def test_idle_is_not_evaluated_without_the_sign_in_read():
    cov = ALL - {"sign_ins"}
    r = _cloud(created=_ago(200), last_sign_in="never", reach="role:X", reach_count=1)
    assert "idle_with_reach" not in _keys(r, cov)
    assert "idle_with_reach" in [x.key for x in rules.not_evaluated(cov)]


# --- disabled -----------------------------------------------------------------
def test_disabled():
    r = _cloud(status="disabled")
    assert _keys(r) == ["disabled"]
    assert rules.severity_of(r, ALL, NOW) == Severity.info
    assert _keys(_cloud(status="unknown")) == []


# --- owner unknown ------------------------------------------------------------
def test_no_owner_with_sponsors_unread_is_unknown_and_one_step_lower():
    cov = ALL - {"sponsors"}
    r = _cloud(owner="unowned", reach="role:X", reach_count=1)
    assert rules.owner_state(r, cov) == "unknown"
    assert rules.owner_state(r, ALL) == "unowned"
    got = {x.key: x for x in rules.matched(r, cov, NOW)}
    assert got["unowned_with_reach"].severity == Severity.medium
    assert got["unowned"].severity == Severity.low
    assert got["unowned"].title.endswith(" (owner unknown)")
    assert rules.severity_of(r, cov, NOW) == Severity.medium
    # the module's own rule is untouched
    assert rules.RULES[0].severity == Severity.high


def test_owner_that_could_not_be_read_is_unknown():
    r = _cloud(owner="unknown", source="defender_agents", reach="role:X", reach_count=1)
    assert rules.owner_state(r, ALL) == "unknown"
    got = {x.key: x for x in rules.matched(r, ALL, NOW)}
    assert got["unowned"].severity == Severity.low
    assert got["unowned_with_reach"].severity == Severity.medium


def test_owned_agent_keeps_the_plain_titles():
    r = _cloud(owner="unowned")
    assert rules.matched(r, ALL, NOW)[0].title == rules.RULES[3].title


def test_severity_is_the_highest_matched_rule():
    r = _cloud(owner="unowned", tenant_wide_grant="true", status="disabled",
               reach="role:Global Administrator", reach_count=1)
    assert rules.severity_of(r, ALL, NOW) == Severity.high
    assert rules.severity_of(_cloud(), ALL, NOW) == Severity.info


# --- applies-to and process signals ------------------------------------------
def test_cloud_rules_never_match_an_endpoint_record_and_the_reverse():
    e = _endpoint(owner="unowned", reach="role:Global Administrator", status="disabled",
                  tenant_wide_grant="true")
    assert _keys(e) == []
    c = _cloud(auto_approve="true", device_type="Server")
    assert _keys(c) == []


def test_process_signal_matches_only_what_its_fields_say():
    p = _endpoint(source="endpoint_process", auto_approve="unknown", owner="unknown",
                  reach="", reach_count=0)
    assert _keys(p) == []
    server = replace(p, device_type="Server")
    assert _keys(server) == ["on_server"]


# --- needs / not_evaluated ----------------------------------------------------
def test_a_rule_whose_read_is_missing_is_never_reported():
    cases = {
        "tenant_wide_grant": (_cloud(tenant_wide_grant="true"), "grants"),
        "auto_approve": (_endpoint(auto_approve="true"), "agent_table"),
        "auto_approve_on_server": (
            _endpoint(auto_approve="true", device_type="Server"), "agent_table"),
        "unowned": (_cloud(owner="unowned"), "owners"),
        "unowned_with_reach": (_cloud(owner="unowned", reach="role:X", reach_count=1), "owners"),
        "takeover": (_cloud(reach="role:Global Administrator"), "roles"),
        "disabled": (_cloud(status="disabled"), "principals"),
    }
    # on_server is evaluated from either endpoint read (I2): it needs both missing
    cases["on_server"] = (_endpoint(device_type="Server"), "agent_table", "process_signals")
    for key, (rec, *reads) in cases.items():
        cov = ALL - set(reads)
        assert key not in _keys(rec, cov), key
        assert key in [x.key for x in rules.not_evaluated(cov)], key
        assert key in _keys(rec, ALL), key
    assert "on_server" not in [x.key for x in rules.not_evaluated(ALL - {"agent_table"})]


def test_everything_is_evaluated_with_full_coverage_and_needs_are_real_reads():
    assert rules.not_evaluated(ALL) == []
    for rule in rules.RULES:
        assert rule.needs <= ALL and rule.needs_one_of <= ALL
        assert rule.needs or rule.needs_one_of
    assert [r.key for r in rules.not_evaluated(frozenset())] == [r.key for r in rules.RULES]


def test_missing_sponsors_does_not_make_the_unowned_rules_unevaluated():
    cov = ALL - {"sponsors"}
    keys = [x.key for x in rules.not_evaluated(cov)]
    assert "unowned" not in keys and "unowned_with_reach" not in keys


# --- incomplete (P7) ----------------------------------------------------------
def test_takeover_is_incomplete_without_the_agent_user_read():
    cov = ALL - {"agent_users"}
    r = _cloud(reach="role:Global Administrator")
    assert "takeover" in _keys(r, cov)
    assert "takeover" in [x.key for x in rules.incomplete(cov)]


@pytest.mark.parametrize("read", ["roles", "app_permissions", "grants", "agent_users"])
@pytest.mark.parametrize("key", ["unowned_with_reach", "idle_with_reach"])
def test_reach_rules_are_incomplete_when_a_reach_read_is_missing(key, read):
    cov = ALL - {read}
    assert key in [x.key for x in rules.incomplete(cov)]
    assert key not in [x.key for x in rules.not_evaluated(cov)]


def test_a_rule_is_never_both_not_evaluated_and_incomplete():
    cov = ALL - {"sign_ins", "grants"}
    assert "idle_with_reach" in [x.key for x in rules.not_evaluated(cov)]
    assert "idle_with_reach" not in [x.key for x in rules.incomplete(cov)]
    for c in (frozenset(), cov, ALL - {"owners", "roles"}, ALL - {"roles", "sign_ins"}):
        both = {x.key for x in rules.not_evaluated(c)} & {x.key for x in rules.incomplete(c)}
        assert not both


def test_full_coverage_has_nothing_incomplete():
    assert rules.incomplete(ALL) == []
