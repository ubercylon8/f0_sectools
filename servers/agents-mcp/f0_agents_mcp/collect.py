"""Read-only collectors: Defender hunting and Microsoft Graph, each degrading to a note."""
from __future__ import annotations

import asyncio
from typing import Any, cast

from f0_sectools_core.redaction.redact import redact_text

from .records import (
    AgentRecord,
    is_agent_tagged,
    parse_defender_agents,
    parse_entra_agents,
    parse_process_signals,
)

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
AGENT_IDENTITY_PATH = "/servicePrincipals/microsoft.graph.agentIdentity"
AGENT_USER_PATH = "/users/microsoft.graph.agentUser"
# Beta endpoint; GraphClient passes an absolute URL through unchanged.
SIGN_IN_ACTIVITY_URL = "https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities"

# A command-line match only counts when the process is a runtime that could be
# RUNNING the tool. The first live run matched on any command line and reported
# 32 "deployments" that were one service/system account sweeping servers: a
# scanner or inventory job whose command lines merely NAME these products.
_PROCESS_KQL = """
let Runtimes = dynamic(["python.exe", "python", "python3", "pythonw.exe", "node.exe", "node",
    "npx", "npx.cmd", "uv", "uv.exe", "uvx", "uvx.exe", "bun", "bun.exe", "deno", "deno.exe",
    "docker", "docker.exe", "dotnet", "dotnet.exe", "java", "java.exe"]);
DeviceProcessEvents
| where Timestamp > ago({days}d)
| extend f = tolower(FileName), c = tolower(ProcessCommandLine)
| extend rt = f in (Runtimes)
| extend Tool = case(
    f in ("n8n.exe", "n8n") or (rt and c has "n8n"), "n8n",
    rt and c has_any ("langchain", "langgraph", "crewai", "autogen", "llama_index",
               "semantic-kernel", "openai-agents"), "agent framework",
    f has "mcp" or (rt and c has_any ("mcp-server", "modelcontextprotocol", "mcp_server",
               "fastmcp")), "mcp server",
    f has_any ("open-webui", "anythingllm", "gpt4all")
        or (rt and c has_any ("open-webui", "anythingllm", "gpt4all")), "local chat ui",
    "")
| where isnotempty(Tool)
| summarize LastSeen = max(Timestamp), Launches = count() by Tool, DeviceId, DeviceName, AccountName
| join kind=leftouter (
    DeviceInfo | where Timestamp > ago({days}d)
    | summarize arg_max(Timestamp, DeviceType) by DeviceId
  ) on DeviceId
| project Tool, DeviceName, AccountName, DeviceType, LastSeen, Launches
"""

_AGENTS_KQL = "AgentsInfo | summarize arg_max(Timestamp, *) by AgentId"


def _note(source: str, exc: Exception) -> str:
    status = getattr(exc, "status", "")
    return redact_text(f"{source} unavailable: {status} {type(exc).__name__}: {exc}")[:240]


async def _hunt(gc: Any, kql: str) -> list[dict[str, Any]]:
    resp = await gc.post("/security/runHuntingQuery", {"Query": kql})
    return resp.get("results") or []


async def collect_defender_agents(gc: Any) -> tuple[list[AgentRecord], str]:
    try:
        return parse_defender_agents(await _hunt(gc, _AGENTS_KQL)), ""
    except Exception as e:  # noqa: BLE001 — every source degrades to a note
        return [], _note("defender agent table", e)


async def collect_process_signals(gc: Any, days: int = 7) -> tuple[list[AgentRecord], str]:
    try:
        return parse_process_signals(await _hunt(gc, _PROCESS_KQL.format(days=int(days)))), ""
    except Exception as e:  # noqa: BLE001
        return [], _note("endpoint process signals", e)


def _people(page: dict[str, Any]) -> list[str]:
    return [str(o.get("userPrincipalName") or o.get("displayName"))
            for o in page.get("value") or []]


async def _related_people(gc: Any, ids: list[str], template: str) -> dict[str, list[str]]:
    """One small call per agent, a few at a time, for owners or sponsors."""
    gate = asyncio.Semaphore(6)

    async def one(sid: str) -> tuple[str, list[str]]:
        async with gate:
            page = await gc.get(template.format(id=sid),
                                params={"$select": "userPrincipalName,displayName"})
        return sid, _people(page)

    return dict(await asyncio.gather(*(one(s) for s in ids)))


def _newest_sign_ins(rows: list[dict[str, Any]]) -> dict[str, str]:
    """appId -> newest lastSignInActivity time. An app with no time is left out."""
    out: dict[str, str] = {}
    for r in rows:
        app = str(r.get("appId") or "")
        when = str((r.get("lastSignInActivity") or {}).get("lastSignInDateTime") or "")
        if app and when and when > out.get(app, ""):  # ISO UTC strings sort by time
            out[app] = when
    return out


async def collect_entra_reads(gc: Any) -> tuple[list[AgentRecord], list[str], frozenset[str]]:
    """Agent identities plus agent-tagged principals, with one note per failed read.

    Losing the base principal list, roles, app permissions or owners fails the
    source (no records, empty coverage). The newer Agent ID pieces (identity
    list, sponsors, agent users, delegated grants, sign-in activity) each degrade
    to a note, so a tenant without ``AgentIdentity.Read.All`` still gets the
    tag-based result. The third value names the reads that succeeded.
    """
    notes: list[str] = []
    done: set[str] = set()

    async def optional(name: str, label: str, call: Any, default: Any) -> Any:
        try:
            result = await call
        except Exception as e:  # noqa: BLE001 — optional enrichment degrades to a note
            notes.append(_note(label, e))
            return default
        done.add(name)
        return result

    try:
        sps = await gc.get_all("/servicePrincipals", params={
            "$select": "id,appId,displayName,tags,createdDateTime,accountEnabled,"
                       "appOwnerOrganizationId",
            "$top": 999})
        by_id = {s["id"]: s for s in sps}
        by_app = {s.get("appId"): s for s in sps if s.get("appId")}
        agents = {s["id"]: s for s in sps if is_agent_tagged(s.get("tags"))}

        identities = await optional(
            "agent_identities", "entra agent identity list (needs AgentIdentity.Read.All)",
            gc.get_all(AGENT_IDENTITY_PATH), [])
        for a in identities:
            # The cast endpoint omits appId; the plain principal row supplies it.
            agents[a["id"]] = {**by_id.get(a["id"], {}), **a}
        ids = set(agents)
        identity_ids = [a["id"] for a in identities]

        role_names = {d["id"]: d.get("displayName", "role") for d in
                      await gc.get_all("/roleManagement/directory/roleDefinitions")}
        assignments = await gc.get_all("/roleManagement/directory/roleAssignments")
        roles: dict[str, list[str]] = {}
        for a in assignments:
            if a.get("principalId") in ids:
                roles.setdefault(a["principalId"], []).append(
                    role_names.get(a.get("roleDefinitionId"), "role"))

        perms: dict[str, list[str]] = {}
        graph = (await gc.get("/servicePrincipals", params={
            "$filter": f"appId eq '{GRAPH_APP_ID}'", "$select": "id,appRoles"})).get("value") or []
        if graph:
            values = {r["id"]: r.get("value") for r in graph[0].get("appRoles") or []}
            for a in await gc.get_all(f"/servicePrincipals/{graph[0]['id']}/appRoleAssignedTo",
                                      params={"$top": 999}):
                if a.get("principalId") in ids:
                    perms.setdefault(a["principalId"], []).append(
                        str(values.get(a.get("appRoleId"), "unknown")))

        owners = await _related_people(gc, sorted(ids), "/servicePrincipals/{id}/owners")
        sponsors = await optional(
            "sponsors", "entra agent sponsors",
            _related_people(gc, identity_ids,
                            "/servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors"),
            {})
        if "agent_identities" not in done:
            done.discard("sponsors")  # no identity list, so nothing was asked

        delegated: dict[str, list[str]] = {}
        tenant_wide: set[str] = set()
        grants = await optional("grants", "entra delegated grants",
                                gc.get_all("/oauth2PermissionGrants"), None)
        for g in grants or []:
            if g.get("clientId") in ids:
                delegated.setdefault(g["clientId"], []).extend(str(g.get("scope") or "").split())
                if g.get("consentType") == "AllPrincipals":
                    tenant_wide.add(g["clientId"])

        agent_user_roles: dict[str, list[str]] = {}
        users = await optional(
            "agent_users", "entra agent users", gc.get_all(AGENT_USER_PATH, params={
                "$select": "id,identityParentId"}), [])
        parent_of = {u["id"]: u.get("identityParentId") for u in users}
        for parent in parent_of.values():
            if parent in ids:
                agent_user_roles.setdefault(parent, [])
        for a in assignments:
            parent = parent_of.get(a.get("principalId"))
            if parent in ids:
                agent_user_roles[cast(str, parent)].append(
                    role_names.get(a.get("roleDefinitionId"), "role"))

        sign_in_rows = await optional(
            "sign_ins", "entra sign-in activity (needs AuditLog.Read.All)",
            gc.get_all(SIGN_IN_ACTIVITY_URL), None)

        records = parse_entra_agents(
            list(agents.values()), roles, perms, owners,
            sponsors_by_sp=sponsors, delegated_by_sp=delegated,
            agent_user_roles_by_sp=agent_user_roles, blueprints=by_app,
            tenant_wide_sps=tenant_wide if grants is not None else None,
            last_sign_in_by_app=(
                _newest_sign_ins(sign_in_rows) if sign_in_rows is not None else None))
        done |= {"principals", "roles", "app_permissions", "owners"}
        return records, notes, frozenset(done)
    except Exception as e:  # noqa: BLE001
        return [], [_note("entra agent identities", e)], frozenset()


async def collect_entra_agents(gc: Any) -> tuple[list[AgentRecord], str, frozenset[str]]:
    """``collect_entra_reads`` with the notes joined into one string."""
    records, notes, coverage = await collect_entra_reads(gc)
    return records, "; ".join(notes), coverage
