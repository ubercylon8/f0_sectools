"""Offline tests for the agent collectors (fake Graph clients, no live platform)."""
from __future__ import annotations

from f0_agents_mcp import collect
from f0_sectools_core.auth.graph import GraphError

MS_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"


class _DeniedClient:
    async def post(self, path, body):
        raise GraphError(403, "Insufficient privileges")

    async def get(self, path, params=None):
        raise GraphError(403, "Insufficient privileges")

    async def get_all(self, path, params=None):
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
        if path.endswith("/sponsors"):
            return {"value": [{"userPrincipalName": "sponsor@corp.local"}]}
        return {"value": []}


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
