"""Read-only collectors: Defender hunting and Microsoft Graph, each degrading to a note.

Every failed read is recorded with a CAUSE, decided in one place (``cause_of``):
``denied`` (HTTP 403), ``error:<status code>`` or ``error:<exception class>``, or
``not_attempted`` when the read it depends on failed. A cause and a note never
hold an exception's message or a response body: those can carry secrets.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any, cast

from .records import (
    AgentRecord,
    is_agent_tagged,
    parse_defender_rows,
    parse_entra_agents,
    parse_process_signals,
)

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
AGENT_IDENTITY_PATH = "/servicePrincipals/microsoft.graph.agentIdentity"
AGENT_USER_PATH = "/users/microsoft.graph.agentUser"
# Beta endpoint; GraphClient passes an absolute URL through unchanged.
SIGN_IN_ACTIVITY_URL = "https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities"

# The Entra reads, in the order they are made. The first is the base read: when it
# fails, every other one is "not_attempted".
ENTRA_READS = ("principals", "agent_identities", "roles", "app_permissions", "owners",
               "sponsors", "grants", "agent_users", "sign_ins")
NOT_ATTEMPTED = "not_attempted"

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


def cause_of(exc: BaseException) -> str:
    """Why a read failed: ``denied``, ``error:<status>`` or ``error:<class name>``.

    Only a status code or a class name: never the message, which can hold a
    response body.
    """
    if isinstance(exc, PeopleReadFailed):
        return exc.cause
    status = getattr(exc, "status", None)
    if isinstance(status, int) and not isinstance(status, bool):
        return "denied" if status == 403 else f"error:{status}"
    return f"error:{type(exc).__name__}"


def _note(source: str, cause: str) -> str:
    return f"{source} unavailable: {cause}"


@dataclass
class Collected:
    """What one source produced: records, notes, the reads that succeeded, and a
    cause for every read of the source that did not."""

    records: list[AgentRecord] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    coverage: frozenset[str] = frozenset()
    causes: dict[str, str] = field(default_factory=dict)


async def _hunt(gc: Any, kql: str) -> list[dict[str, Any]]:
    resp = await gc.post("/security/runHuntingQuery", {"Query": kql})
    return resp.get("results") or []


async def read_agent_table(gc: Any) -> Collected:
    """Defender's agent table (read ``agent_table``).

    The rows are parsed one at a time OUTSIDE the read's ``try``: a row our
    parser cannot read is skipped and counted in a note, and never makes the
    table look unread.
    """
    try:
        rows = await _hunt(gc, _AGENTS_KQL)
    except Exception as e:  # noqa: BLE001 — every source degrades to a note
        cause = cause_of(e)
        return Collected(notes=[_note("defender agent table", cause)],
                         causes={"agent_table": cause})
    records, skipped = parse_defender_rows(rows)
    notes = [f"defender agent table: {skipped} row(s) skipped, shape not readable"
             ] if skipped else []
    return Collected(records=records, notes=notes, coverage=frozenset({"agent_table"}))


async def read_process_signals(gc: Any, days: int = 7) -> Collected:
    """Agent runtimes seen in process events (read ``process_signals``)."""
    try:
        records = parse_process_signals(await _hunt(gc, _PROCESS_KQL.format(days=int(days))))
    except Exception as e:  # noqa: BLE001
        cause = cause_of(e)
        return Collected(notes=[_note("endpoint process signals", cause)],
                         causes={"process_signals": cause})
    return Collected(records=records, coverage=frozenset({"process_signals"}))


async def collect_defender_agents(gc: Any) -> tuple[list[AgentRecord], str]:
    got = await read_agent_table(gc)
    return got.records, "; ".join(got.notes)


async def collect_process_signals(gc: Any, days: int = 7) -> tuple[list[AgentRecord], str]:
    got = await read_process_signals(gc, days)
    return got.records, "; ".join(got.notes)


def _people(page: dict[str, Any]) -> list[str]:
    """Owner or sponsor names.

    Graph returns an object the app may not read in full (a group, without a
    group-read permission) with its ``id`` and ``@odata.type`` but null names.
    Dropping it would call an owned agent unowned, the unsafe direction, so an
    object with an id and no name counts as ``<type> (name not readable)``.
    Anything with neither a name nor an id is not counted.
    """
    out = []
    for o in page.get("value") or []:
        if not isinstance(o, dict):
            continue
        name = o.get("userPrincipalName") or o.get("displayName")
        if name:
            out.append(str(name))
        elif o.get("id"):
            kind = str(o.get("@odata.type") or "").rsplit(".", 1)[-1].lower() or "owner"
            out.append(f"{kind} (name not readable)")
    return out


class PeopleReadFailed(Exception):
    """Every per-agent call of an owner or sponsor read failed."""

    def __init__(self, cause: str) -> None:
        super().__init__(cause)
        self.cause = cause


async def _related_people(
    gc: Any, ids: list[str], template: str
) -> tuple[dict[str, list[str]], dict[str, str]]:
    """Owners or sponsors of every id, read in Graph JSON batches of 20.

    Returns (people by id, cause by id for each call that failed). One failed
    item costs only that agent's answer. When there were calls and every one
    failed, raises ``PeopleReadFailed`` with the most frequent cause, so the
    read as a whole is reported unread. A failure of the batch call itself
    propagates to the caller's ``optional``.
    """
    urls = [template.format(id=sid) + "?$select=id,userPrincipalName,displayName"
            for sid in ids]
    found: dict[str, list[str]] = {}
    failed: dict[str, str] = {}
    for sid, (status, body) in zip(ids, await gc.batch_get(urls) if urls else [], strict=True):
        if status == 200 and isinstance(body.get("value"), list):
            found[sid] = _people(body)
        elif status == 200:  # a body that listed nothing is not "no owners"
            failed[sid] = "error:BadBody"
        else:
            failed[sid] = "denied" if status == 403 else f"error:{status}"
    if failed and not found:
        raise PeopleReadFailed(Counter(failed.values()).most_common(1)[0][0])
    return found, failed


def _failed_calls_note(label: str, failed: dict[str, str], total: int, effect: str) -> str:
    by_cause = ", ".join(f"{c}: {n}" for c, n in sorted(Counter(failed.values()).items()))
    return f"{label}: {len(failed)} of {total} call(s) failed ({by_cause}); {effect}"


def _newest_sign_ins(rows: list[dict[str, Any]]) -> dict[str, str]:
    """appId -> newest lastSignInActivity time. An app with no time is left out."""
    out: dict[str, str] = {}
    for r in rows:
        app = str(r.get("appId") or "")
        when = str((r.get("lastSignInActivity") or {}).get("lastSignInDateTime") or "")
        if app and when and when > out.get(app, ""):  # ISO UTC strings sort by time
            out[app] = when
    return out


async def _role_reads(gc: Any) -> tuple[dict[str, str], list[dict[str, Any]]]:
    names = {d["id"]: d.get("displayName", "role") for d in
             await gc.get_all("/roleManagement/directory/roleDefinitions")}
    return names, await gc.get_all("/roleManagement/directory/roleAssignments")


async def _app_permission_reads(gc: Any, ids: set[str]) -> dict[str, list[str]]:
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
    return perms


async def read_entra(gc: Any) -> Collected:
    """Agent identities plus agent-tagged principals, with a cause per failed read.

    The service-principal list is the base read: losing it fails the source (no
    records, every other Entra read ``not_attempted``). Every other read degrades
    on its own (roles, app permissions, owners, the Agent ID pieces, grants,
    sign-in activity), so a tenant without ``AgentIdentity.Read.All`` still gets
    the tag-based result, and the rules that need a lost read are not evaluated.
    """
    notes: list[str] = []
    done: set[str] = set()
    causes: dict[str, str] = {}

    async def optional(name: str, label: str, call: Any, default: Any) -> Any:
        try:
            result = await call
        except Exception as e:  # noqa: BLE001 — each read degrades to a note
            causes[name] = cause_of(e)
            notes.append(_note(label, causes[name]))
            return default
        done.add(name)
        return result

    def failed(name: str, label: str, e: BaseException) -> Collected:
        cause = cause_of(e)
        rest = {r: NOT_ATTEMPTED for r in ENTRA_READS if r != name}
        return Collected(notes=[*notes, _note(label, cause)],
                         causes={**rest, **causes, name: cause})

    try:
        sps = await gc.get_all("/servicePrincipals", params={
            "$select": "id,appId,displayName,tags,createdDateTime,accountEnabled,"
                       "appOwnerOrganizationId",
            "$top": 999})
    except Exception as e:  # noqa: BLE001
        return failed("principals", "entra service principals", e)
    done.add("principals")

    try:
        by_id = {s["id"]: s for s in sps if s.get("id")}
        by_app = {s.get("appId"): s for s in sps if s.get("appId")}
        agents = {s["id"]: s for s in sps if s.get("id") and is_agent_tagged(s.get("tags"))}

        identities = await optional(
            "agent_identities", "entra agent identity list (needs AgentIdentity.Read.All)",
            gc.get_all(AGENT_IDENTITY_PATH), [])
        identity_ids = [a["id"] for a in identities if isinstance(a, dict) and a.get("id")]
        for a in identities:
            if isinstance(a, dict) and a.get("id"):
                # The cast endpoint omits appId; the plain principal row supplies it.
                agents[a["id"]] = {**by_id.get(a["id"], {}), **a}
        ids = set(agents)

        role_names, assignments = await optional(
            "roles", "entra directory roles", _role_reads(gc), ({}, []))
        roles: dict[str, list[str]] = {}
        for a in assignments:
            if a.get("principalId") in ids:
                roles.setdefault(a["principalId"], []).append(
                    role_names.get(a.get("roleDefinitionId"), "role"))

        perms = await optional("app_permissions", "entra application permissions",
                               _app_permission_reads(gc, ids), {})

        owners, owners_failed = await optional("owners", "entra owners", _related_people(
            gc, sorted(ids), "/servicePrincipals/{id}/owners"), (None, {}))
        if owners_failed:
            notes.append(_failed_calls_note("entra owners", owners_failed, len(ids),
                                            "those agents' owner is unknown"))

        if "agent_identities" in done:
            sponsors, sponsors_failed = await optional(
                "sponsors", "entra agent sponsors",
                _related_people(gc, identity_ids,
                                "/servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors"),
                ({}, {}))
            if sponsors_failed:
                notes.append(_failed_calls_note(
                    "entra agent sponsors", sponsors_failed, len(identity_ids),
                    "an agent with no owner among them is owner unknown"))
        else:
            causes["sponsors"] = NOT_ATTEMPTED  # no identity list, so nothing to ask
            sponsors, sponsors_failed = {}, {}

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
        parent_of = {u["id"]: u.get("identityParentId") for u in users
                     if isinstance(u, dict) and u.get("id")}
        for parent in parent_of.values():
            if parent in ids:
                agent_user_roles.setdefault(cast(str, parent), [])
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
            owners_unread=frozenset(owners_failed) | frozenset(sponsors_failed),
            sponsors_by_sp=sponsors, delegated_by_sp=delegated,
            agent_user_roles_by_sp=agent_user_roles, blueprints=by_app,
            tenant_wide_sps=tenant_wide if grants is not None else None,
            last_sign_in_by_app=(
                _newest_sign_ins(sign_in_rows) if sign_in_rows is not None else None))
    except Exception as e:  # noqa: BLE001 — an odd shape in our own processing
        return failed("principals", "entra agent identities", e)
    return Collected(records=records, notes=notes, coverage=frozenset(done), causes=causes)


async def collect_entra_reads(gc: Any) -> tuple[list[AgentRecord], list[str], frozenset[str]]:
    """``read_entra`` as (records, notes, the reads that succeeded)."""
    got = await read_entra(gc)
    return got.records, got.notes, got.coverage


async def collect_entra_agents(gc: Any) -> tuple[list[AgentRecord], str, frozenset[str]]:
    """``collect_entra_reads`` with the notes joined into one string."""
    records, notes, coverage = await collect_entra_reads(gc)
    return records, "; ".join(notes), coverage
