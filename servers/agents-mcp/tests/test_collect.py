"""Offline tests for the agent collectors (fake Graph clients, no live platform)."""
from __future__ import annotations

from datetime import UTC, datetime

import pytest
from f0_agents_mcp import collect, tools
from f0_agents_mcp.inventory import Snapshot
from f0_sectools_core.auth.graph import GraphError

MS_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"


class _DeniedClient:
    async def post(self, path, body):
        raise GraphError(403, "Insufficient privileges")

    async def get(self, path, params=None):
        raise GraphError(403, "Insufficient privileges")

    async def get_all(self, path, params=None):
        raise GraphError(403, "Insufficient privileges")

    async def batch_get(self, urls, *, concurrency=4):
        raise GraphError(403, "Insufficient privileges")


async def test_collectors_degrade_to_a_note_instead_of_raising():
    client = _DeniedClient()
    collectors = (
        collect.collect_defender_agents,
        collect.collect_process_signals,
        collect.collect_entra_agents,
    )
    for collector in collectors:
        records, note, *coverage = await collector(client)
        assert not any(coverage)  # a failed source reports no successful read
        assert records == []
        assert "denied" in note and "Insufficient" not in note  # a cause, never the message


class _EntraFake:
    """Routes by path. ``deny`` lists path fragments that answer 403."""

    def __init__(self, deny=()):
        self.deny = tuple(deny)

    def _check(self, path):
        if any(d in path for d in self.deny):
            raise GraphError(403, "Insufficient privileges")

    async def get_all(self, path, params=None):
        self._check(path)
        if path == "/servicePrincipals":
            return [
                {"id": "sp-tag", "appId": "app-tag", "displayName": "Old bot",
                 "tags": ["power-virtual-agents-1"], "accountEnabled": True},
                {"id": "sp-agent", "appId": "app-agent", "displayName": "New bot", "tags": [],
                 "accountEnabled": True},
                {"id": "sp-bp", "appId": "bp-1", "appOwnerOrganizationId": MS_TENANT,
                 "displayName": "Microsoft Copilot Studio agent identity blueprint", "tags": []},
                {"id": "sp-other", "appId": "app-x", "displayName": "Payroll API", "tags": []},
            ]
        if path.endswith("microsoft.graph.agentIdentity"):
            return [{"id": "sp-agent", "displayName": "New bot", "accountEnabled": True,
                     "agentIdentityBlueprintId": "bp-1", "tags": []}]
        if path.endswith("microsoft.graph.agentUser"):
            return [{"id": "user-1", "identityParentId": "sp-agent"}]
        if path.endswith("/roleDefinitions"):
            return [{"id": "rd-1", "displayName": "Some Reader"}]
        if path.endswith("/roleAssignments"):
            return [{"principalId": "user-1", "roleDefinitionId": "rd-1"}]
        if path == "/oauth2PermissionGrants":
            return [{"clientId": "sp-agent", "scope": "Runtime.All"}]
        return []

    async def get(self, path, params=None):
        self._check(path)
        return {"value": []}

    async def batch_get(self, urls, *, concurrency=4):
        self._check(urls[0])
        return [(200, {"value": [{"userPrincipalName": "sponsor@corp.local"}]}
                 if "/sponsors" in u else {"value": []}) for u in urls]


async def test_collect_entra_agents_merges_agent_identities_with_tagged_principals():
    records, note, _ = await collect.collect_entra_agents(_EntraFake())
    assert note == ""
    by_id = {r.agent_id: r for r in records}
    assert set(by_id) == {"sp-tag", "sp-agent"}
    agent = by_id["sp-agent"]
    assert agent.platform == "CopilotStudio"
    assert agent.identity == "app-agent"
    assert agent.owner == "sponsor:sponsor@corp.local"
    assert "delegated:Runtime.All" in agent.reach
    assert "agent-user-role:Some Reader" in agent.reach
    assert by_id["sp-tag"].owner == "unowned"


async def test_collect_entra_agents_keeps_tagged_results_when_agent_id_is_denied():
    fake = _EntraFake(deny=("agentIdentity", "agentUser"))
    records, note, _ = await collect.collect_entra_agents(fake)
    assert [r.agent_id for r in records] == ["sp-tag"]
    assert "denied" in note and "AgentIdentity.Read.All" in note


class _GrantsAndSignIns(_EntraFake):
    def __init__(self, grants=None, sign_ins=None, deny=()):
        super().__init__(deny)
        self.grants = grants if grants is not None else []
        self.sign_ins = sign_ins if sign_ins is not None else []

    async def get_all(self, path, params=None):
        if path == "/oauth2PermissionGrants":
            self._check(path)
            return self.grants
        if path == collect.SIGN_IN_ACTIVITY_URL:
            self._check("reports/")
            return self.sign_ins
        return await super().get_all(path, params)


def _agent(records):
    return next(r for r in records if r.agent_id == "sp-agent")


async def test_grants_mark_a_tenant_wide_consent():
    wide = {"clientId": "sp-agent", "scope": "Mail.Read", "consentType": "AllPrincipals"}
    one = {"clientId": "sp-agent", "scope": "Mail.Read", "consentType": "Principal"}
    records, _, coverage = await collect.collect_entra_agents(_GrantsAndSignIns([one, wide]))
    assert _agent(records).tenant_wide_grant == "true" and "grants" in coverage
    records, _, _ = await collect.collect_entra_agents(_GrantsAndSignIns([one]))
    assert _agent(records).tenant_wide_grant == "false"
    records, note, coverage = await collect.collect_entra_agents(
        _GrantsAndSignIns(deny=("oauth2PermissionGrants",)))
    assert _agent(records).tenant_wide_grant == "unknown"
    assert "grants" not in coverage and "entra delegated grants" in note


async def test_sign_in_activity_joins_on_app_id_and_takes_the_newest():
    def row(app, when):
        return {"appId": app, "lastSignInActivity": {"lastSignInDateTime": when}}

    rows = [row("app-agent", "2026-11-01T00:00:00Z"), row("app-agent", "2026-12-01T00:00:00Z"),
            row("app-agent", "2026-10-01T00:00:00Z"), row("app-other", "2026-12-05T00:00:00Z")]
    records, _, coverage = await collect.collect_entra_agents(_GrantsAndSignIns(sign_ins=rows))
    assert _agent(records).last_sign_in == "2026-12-01T00:00:00Z"
    assert "sign_ins" in coverage


async def test_agent_with_no_sign_in_row_reads_never():
    records, _, coverage = await collect.collect_entra_agents(_GrantsAndSignIns())
    assert _agent(records).last_sign_in == "never"
    assert "sign_ins" in coverage


async def test_sign_in_read_denied_leaves_last_sign_in_empty_and_out_of_coverage():
    records, note, coverage = await collect.collect_entra_agents(
        _GrantsAndSignIns(deny=("reports/",)))
    assert _agent(records).last_sign_in == ""
    assert "sign_ins" not in coverage and "AuditLog.Read.All" in note
    assert {"principals", "roles", "app_permissions", "owners"} <= coverage


# --- owners and sponsors are read in one batch ---------------------------------

TEMPLATE = "/servicePrincipals/{id}/owners"
SELECT = "?$select=id,userPrincipalName,displayName"


class _BatchFake:
    def __init__(self, answer):
        self.answer, self.calls = answer, []

    async def batch_get(self, urls, *, concurrency=4):
        self.calls.append(list(urls))
        return [self.answer(u) for u in urls]


async def test_related_people_makes_one_batch_call_with_the_select():
    ids = [f"sp-{i}" for i in range(45)]
    fake = _BatchFake(lambda u: (200, {"value": [{"userPrincipalName": "o@corp.local"}]}))
    found, failed = await collect._related_people(fake, ids, TEMPLATE)
    assert fake.calls == [[TEMPLATE.format(id=i) + SELECT for i in ids]]
    assert failed == {} and found["sp-44"] == ["o@corp.local"]


async def test_related_people_one_failed_item_does_not_lose_the_others():
    def answer(u):
        if "sp-1/" in u:
            return 403, {}
        if "sp-2/" in u:
            return 500, {}
        return 200, {"value": [{"displayName": "Some Person"}]}

    found, failed = await collect._related_people(
        _BatchFake(answer), ["sp-0", "sp-1", "sp-2"], TEMPLATE)
    assert failed == {"sp-1": "denied", "sp-2": "error:500"}
    assert found == {"sp-0": ["Some Person"]}


async def test_related_people_raises_with_the_most_frequent_cause_when_all_fail():
    def answer(u):
        return (403, {}) if "sp-0/" in u else (500, {})

    with pytest.raises(collect.PeopleReadFailed) as err:
        await collect._related_people(_BatchFake(answer), ["sp-0", "sp-1", "sp-2"], TEMPLATE)
    assert err.value.cause == "error:500"


def test_people_counts_a_named_user_and_a_nameless_object_with_an_id():
    user = {"id": "u1", "userPrincipalName": "a@corp.local", "displayName": "A"}
    group = {"id": "g1", "@odata.type": "#microsoft.graph.group",
             "userPrincipalName": None, "displayName": None}
    bare = {"id": "x1"}
    assert collect._people({"value": [user, group, bare, {}, "text", {"id": ""}]}) == [
        "a@corp.local", "group (name not readable)", "owner (name not readable)"]


class _OnlyGroupSponsor(_EntraFake):
    async def batch_get(self, urls, *, concurrency=4):
        group = {"id": "g1", "@odata.type": "#microsoft.graph.group",
                 "displayName": None, "userPrincipalName": None}
        return [(200, {"value": [group]} if "/sponsors" in u else {"value": []}) for u in urls]


async def test_an_agent_whose_only_sponsor_is_a_nameless_group_is_not_unowned():
    got = await collect.read_entra(_OnlyGroupSponsor())
    agent = next(r for r in got.records if r.agent_id == "sp-agent")
    assert agent.owner != "unowned"
    assert "group (name not readable)" in agent.owner


async def test_related_people_a_200_without_a_value_list_is_a_failed_item():
    def answer(u):
        if "sp-0/" in u:
            return 200, {}
        if "sp-1/" in u:
            return 200, {"value": None}
        if "sp-2/" in u:
            return 200, {"value": []}
        return 200, {"value": [{"displayName": "Some Person"}]}

    found, failed = await collect._related_people(
        _BatchFake(answer), ["sp-0", "sp-1", "sp-2", "sp-3"], TEMPLATE)
    assert failed == {"sp-0": "error:BadBody", "sp-1": "error:BadBody"}
    assert "sp-0" not in found and "sp-1" not in found
    assert found["sp-2"] == [] and found["sp-3"] == ["Some Person"]


class _OwnersFake(_EntraFake):
    """Owner answers come from ``owner_answer(url)``; ``extra`` adds tagged agents so
    the owners read spans more than one batch."""

    def __init__(self, owner_answer=None, raises=None, extra=0):
        super().__init__()
        self.owner_answer, self.raises, self.extra = owner_answer, raises, extra

    async def get_all(self, path, params=None):
        rows = await super().get_all(path, params)
        if path == "/servicePrincipals":
            rows = rows + [{"id": f"sp-x{i:02d}", "appId": f"app-x{i:02d}",
                            "displayName": f"Bot {i}", "tags": ["power-virtual-agents-1"],
                            "accountEnabled": True} for i in range(self.extra)]
        return rows

    async def batch_get(self, urls, *, concurrency=4):
        if self.raises and "/owners" in urls[0]:
            raise self.raises
        out = []
        for u in urls:
            if "/owners" in u and self.owner_answer:
                out.append(self.owner_answer(u))
            else:
                out.append((200, {"value": []}))
        return out


def _owned(u):
    return 200, {"value": [{"userPrincipalName": "o@corp.local"}]}


async def test_every_owners_item_failing_leaves_the_read_unread_and_owners_unknown():
    got = await collect.read_entra(_OwnersFake(lambda u: (503, {})))
    assert "owners" not in got.coverage
    assert got.causes["owners"] == "error:503"
    assert "principals" in got.coverage
    assert got.records and all(r.owner == "unknown" for r in got.records)

    snap = Snapshot(tuple(got.records), got.coverage, tuple(got.notes),
                    "2026-12-06T12:00:00+00:00", causes=got.causes)
    titles = [f.title for f in tools.get_agent_summary(
        snap, datetime(2026, 12, 6, 12, 0, tzinfo=UTC))]
    assert any(t.startswith("Unowned agent: not evaluated") for t in titles)
    assert any(t.startswith("Unowned agent with reach: not evaluated") for t in titles)


async def test_one_failed_owners_batch_costs_only_its_agents():
    # 22 extra tagged agents plus the base ones: the sorted ids span two batches.
    def answer(u):
        return (503, {}) if u.split("/")[2] < "sp-x10" else _owned(u)

    got = await collect.read_entra(_OwnersFake(answer, extra=22))
    assert "owners" in got.coverage
    by_id = {r.agent_id: r for r in got.records}
    failed_ids = [i for i in by_id if i < "sp-x10"]
    assert failed_ids and all(by_id[i].owner == "unknown" for i in failed_ids)
    ok = [r for i, r in by_id.items() if i >= "sp-x10"]
    assert ok and all(r.owner != "unknown" for r in ok)
    assert any(n.startswith("entra owners:") and "call(s) failed" in n and "error:503" in n
               for n in got.notes)


async def test_a_non_graph_exception_from_batch_get_is_reported_by_class_name():
    got = await collect.read_entra(_OwnersFake(raises=RuntimeError("boom")))
    assert "owners" not in got.coverage
    assert got.causes["owners"] == "error:RuntimeError"
    assert all(r.owner == "unknown" for r in got.records)
