"""Agent inventory: one local register of every AI agent the tenant can see.

Usage:
    uv run python scripts/agent_inventory.py [--out reports/agent-inventory] [--days 7]

Read-only. Three sources, each of which degrades to a note if it is unavailable:

  * defender_agents   Defender advanced hunting ``AgentsInfo`` — agents discovered
                      on endpoints (coding agents, chat apps, model runners), with
                      their configured tool (MCP) servers and auto-approve setting.
  * entra             Entra Agent ID agent identities (needs
                      ``AgentIdentity.Read.All``) merged with service principals
                      that carry the older agent tags, with owners, sponsors,
                      directory roles, Graph application permissions, delegated
                      grants and any attached agent user account.
  * endpoint_process  Deployed automation the agent table does not model
                      (n8n, agent frameworks, standalone MCP servers).

Privacy contract: names (people, devices, agents) are written ONLY to the local
register files, created owner-readable (0600). Standard output carries counts and
product names only, so the summary is safe to paste into a model conversation.
MCP command arguments are never stored: they routinely carry API keys.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
from collections import Counter
from dataclasses import asdict, dataclass, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.redaction.redact import redact_text

GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
AGENT_IDENTITY_PATH = "/servicePrincipals/microsoft.graph.agentIdentity"
AGENT_USER_PATH = "/users/microsoft.graph.agentUser"
# Tenants that publish Microsoft's own first-party applications. A blueprint
# owned by one of them has a product name; any other blueprint name is tenant data.
MICROSOFT_TENANT_IDS = frozenset({
    "f8cdef31-a31e-4b4a-93e4-5f571e91255a", "72f988bf-86f1-41af-91ab-2d7cd011db47",
})

# Substrings (lower-case) of the tags the Microsoft agent platforms stamp on a
# service principal. Deliberately NOT a bare "agent": that would match unrelated
# integration tags.
_AGENT_TAG_MARKERS = (
    "agentcreatedby:", "agenticapp", "agenticinstance", "aiagentbuilder",
    "power-virtual-agents", "agentguid:",
)

# Ordered: the first matching rule wins, so the specific coding tools are tested
# before the vendor's desktop chat app that shares a name ("Claude Code" vs
# "Claude Desktop").
_KIND_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("coding_agent", ("copilot", "claude code", "codex", "cline", "antigravity",
                      "gemini code", "opencode", "cursor", "aider")),
    ("model_runner", ("ollama", "lm studio", "ai studio", "ai foundry", "ai toolkit")),
    ("chat_app", ("desktop", "chatgpt", "perplexity", "claude")),
    ("automation", ("n8n", "agent framework", "mcp server", "local chat ui")),
)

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


@dataclass(frozen=True)
class AgentRecord:
    source: str
    kind: str
    product: str
    platform: str
    agent_id: str
    owner: str
    device: str
    device_type: str
    identity: str
    auto_approve: str
    reach: str
    reach_count: int
    last_seen: str
    notes: str = ""
    status: str = "active"


def classify_product(name: str) -> str:
    low = (name or "").lower()
    for kind, needles in _KIND_RULES:
        if any(n in low for n in needles):
            return kind
    return "other"


def is_agent_tagged(tags: list[str] | None) -> bool:
    return any(m in str(t).lower() for t in (tags or []) for m in _AGENT_TAG_MARKERS)


def _as_obj(value: Any) -> Any:
    """AgentsInfo nests JSON inside strings at more than one level; unwrap it."""
    if isinstance(value, str) and value[:1] in "{[":
        try:
            return json.loads(value)
        except ValueError:
            return value
    return value


def _server_names(items: Any) -> list[str]:
    names = []
    for item in _as_obj(items) or []:
        obj = _as_obj(item)
        if isinstance(obj, dict) and obj.get("name"):
            names.append(str(obj["name"]))  # name only: commandArgs may hold secrets
    return names


def _flag(value: Any) -> str:
    low = str(value).strip().lower()
    return low if low in ("true", "false") else "unknown"


def parse_defender_agents(rows: list[dict[str, Any]]) -> list[AgentRecord]:
    out: list[AgentRecord] = []
    for row in rows:
        if str(row.get("LifecycleStatus") or "").lower() == "deleted":
            continue
        raw = _as_obj(row.get("RawAgentInfo")) or {}
        raw = raw if isinstance(raw, dict) else {}
        meta = raw.get("localAgentMetadata") or {}
        servers = _server_names(raw.get("mcpServers")) + _server_names(meta.get("localMcps"))
        servers = sorted(set(servers))
        name = str(row.get("Name") or "")
        owner = str(meta.get("upn") or meta.get("accountName") or "unknown")
        out.append(AgentRecord(
            source="defender_agents",
            kind=classify_product(name),
            product=name,
            platform=str(row.get("Platform") or ""),
            agent_id=str(row.get("AgentId") or ""),
            owner=owner,
            device=str(meta.get("deviceName") or ""),
            device_type=str(meta.get("deviceType") or ""),
            identity=owner,  # a local agent acts as the person who runs it
            auto_approve=_flag(meta.get("autoApprove")),
            reach="; ".join(f"mcp:{s}" for s in servers),
            reach_count=len(servers),
            last_seen=str(row.get("LastUpdatedDateTime") or row.get("Timestamp") or ""),
            notes=f"version {row.get('Version')}" if row.get("Version") else "",
        ))
    return out


# Values the Microsoft agent platforms write after "AgentCreatedBy:". A tag is
# set by whoever owns the service principal, so any other value is free text
# and must not reach standard output.
_KNOWN_CREATORS = {"copilotstudio": "CopilotStudio", "foundry": "Foundry"}


def _platform_from_tags(tags: list[str]) -> tuple[str, str]:
    """Return (printable platform label, raw creator tag to keep in the notes)."""
    for t in tags:
        if str(t).lower().startswith("agentcreatedby:"):
            raw = str(t).split(":", 1)[1]
            known = _KNOWN_CREATORS.get(raw.strip().lower())
            return (known, "") if known else ("tagged agent", raw)
    if any("power-virtual-agents" in str(t).lower() for t in tags):
        return "CopilotStudio", ""
    return "EntraAgentID", ""


def blueprint_label(blueprint: dict[str, Any] | None) -> str:
    """Printable platform label for an agent blueprint.

    Only a Microsoft-published blueprint has a product name. A blueprint the
    tenant (or a third party) registered is named by its owner, so its name is
    kept out of the label and goes to the register's notes instead.
    """
    if not blueprint:
        return "unknown blueprint"
    if blueprint.get("appOwnerOrganizationId") not in MICROSOFT_TENANT_IDS:
        return "tenant blueprint"
    name = str(blueprint.get("displayName") or "")
    if "copilot studio" in name.lower():
        return "CopilotStudio"
    return name or "Microsoft blueprint"


def accountable_party(owners: list[str], sponsors: list[str]) -> str:
    """Who answers for a cloud agent, or "unowned".

    POLICY DECISION (control 14, "every agent has a named owner"): an Entra
    *owner* administers the identity; a *sponsor* is the person accountable for
    the agent's purpose. This default accepts either one and marks sponsors so
    the register shows which it was. Tighten it here if only an owner, or only
    a sponsor, should count.
    """
    people = list(owners) + [f"sponsor:{s}" for s in sponsors]
    return "; ".join(people) if people else "unowned"


def _status(account_enabled: Any) -> str:
    if account_enabled is None:
        return "unknown"
    return "active" if account_enabled else "disabled"


def parse_entra_agents(
    sps: list[dict[str, Any]],
    roles_by_sp: dict[str, list[str]],
    perms_by_sp: dict[str, list[str]],
    owners_by_sp: dict[str, list[str]],
    *,
    sponsors_by_sp: dict[str, list[str]] | None = None,
    delegated_by_sp: dict[str, list[str]] | None = None,
    agent_user_roles_by_sp: dict[str, list[str]] | None = None,
    blueprints: dict[str, dict[str, Any]] | None = None,
) -> list[AgentRecord]:
    """Keep principals that are agents: an Entra agent identity, or agent-tagged."""
    sponsors_by_sp = sponsors_by_sp or {}
    delegated_by_sp = delegated_by_sp or {}
    agent_user_roles_by_sp = agent_user_roles_by_sp or {}
    blueprints = blueprints or {}
    out: list[AgentRecord] = []
    for sp in sps:
        tags = sp.get("tags") or []
        blueprint_id = sp.get("agentIdentityBlueprintId")
        if not (blueprint_id or is_agent_tagged(tags)):
            continue
        sid = str(sp.get("id") or "")
        reach = [f"role:{r}" for r in sorted(roles_by_sp.get(sid, []))]
        reach += [f"permission:{p}" for p in sorted(perms_by_sp.get(sid, []))]
        reach += [f"delegated:{s}" for s in sorted(set(delegated_by_sp.get(sid, [])))]
        if sid in agent_user_roles_by_sp:
            # An agent user is a real user account the agent signs in as.
            reach.append("agent-user")
            reach += [f"agent-user-role:{r}" for r in sorted(agent_user_roles_by_sp[sid])]
        notes = ["created date shown; sign-in activity not collected"]
        if blueprint_id:
            blueprint = blueprints.get(str(blueprint_id))
            platform = blueprint_label(blueprint)
            if platform == "tenant blueprint" and blueprint:
                notes.append(f"blueprint: {blueprint.get('displayName')}")
        else:
            platform, creator = _platform_from_tags(tags)
            if creator:
                notes.append(f"creator tag: {creator}")
        out.append(AgentRecord(
            source="entra",
            kind="cloud_agent",
            product=str(sp.get("displayName") or ""),
            platform=platform,
            agent_id=sid,
            owner=accountable_party(owners_by_sp.get(sid) or [], sponsors_by_sp.get(sid) or []),
            device="",
            device_type="Cloud",
            identity=str(sp.get("appId") or ""),
            auto_approve="unknown",
            reach="; ".join(reach),
            reach_count=len(reach),
            last_seen=str(sp.get("createdDateTime") or ""),
            notes="; ".join(notes),
            status=_status(sp.get("accountEnabled")),
        ))
    return out


def parse_process_signals(rows: list[dict[str, Any]]) -> list[AgentRecord]:
    return [
        AgentRecord(
            source="endpoint_process",
            kind="automation",
            product=str(r.get("Tool") or ""),
            platform="Endpoint",
            agent_id=f"{r.get('Tool')}|{r.get('DeviceName')}|{r.get('AccountName')}",
            owner=str(r.get("AccountName") or "unknown"),
            device=str(r.get("DeviceName") or ""),
            device_type=str(r.get("DeviceType") or ""),
            identity=str(r.get("AccountName") or "unknown"),
            auto_approve="unknown",
            reach="",
            reach_count=0,
            last_seen=str(r.get("LastSeen") or ""),
            notes="matched on process command line; verify before acting",
        )
        for r in rows
    ]


def summarize(records: list[AgentRecord]) -> dict[str, Any]:
    """Counts and product names only — never an owner, device or agent name."""
    local = [r for r in records if r.source != "entra"]
    cloud = [r for r in records if r.source == "entra"]
    return {
        "total": len(records),
        "by_source": dict(Counter(r.source for r in records)),
        "by_kind": dict(Counter(r.kind for r in records)),
        "local_products": dict(Counter(r.product for r in local).most_common(25)),
        "cloud_platforms": dict(Counter(r.platform for r in cloud)),
        "auto_approve_true": sum(r.auto_approve == "true" for r in records),
        "with_tool_servers": sum(1 for r in local if r.reach_count),
        "on_servers": sum(r.device_type == "Server" for r in records),
        "cloud_unowned": sum(r.owner == "unowned" for r in cloud),
        "cloud_sponsor_only": sum(
            r.owner != "unowned" and all(p.startswith("sponsor:") for p in r.owner.split("; "))
            for r in cloud),
        "cloud_disabled": sum(r.status == "disabled" for r in cloud),
        "cloud_with_roles_or_permissions": sum(r.reach_count > 0 for r in cloud),
        # Role, permission and scope names are product vocabulary, not tenant names.
        "cloud_reach": dict(Counter(
            item for r in cloud for item in r.reach.split("; ") if item).most_common(25)),
        "distinct_owners": len({r.owner for r in local if r.owner != "unknown"}),
        "distinct_devices": len({r.device for r in local if r.device}),
    }


_FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: Any) -> Any:
    """Stop a spreadsheet from running a cell as a formula (CWE-1236).

    Agent, device and account names are set by tenant users, and the CSV register
    is meant to be opened by an analyst. A leading apostrophe makes the cell text.
    """
    if isinstance(value, str) and value.startswith(_FORMULA_LEADS):
        return "'" + value
    return value


def write_register(records: list[AgentRecord], out_dir: Path, date: str) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = [{k: redact_text(str(v)) if isinstance(v, str) else v for k, v in asdict(r).items()}
            for r in records]
    csv_path = out_dir / f"agent-inventory-{date}.csv"
    json_path = out_dir / f"agent-inventory-{date}.json"
    for path in (csv_path, json_path):
        # Create owner-only BEFORE writing: the register names people and devices.
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600))
        os.chmod(path, 0o600)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=[f.name for f in fields(AgentRecord)])
        writer.writeheader()
        writer.writerows({k: _csv_cell(v) for k, v in row.items()} for row in rows)
    json_path.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return csv_path, json_path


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


async def collect_entra_agents(gc: Any) -> tuple[list[AgentRecord], str]:
    """Agent identities plus agent-tagged principals.

    Losing the base principal list, roles or owners fails the source. The newer
    Agent ID pieces (identity list, sponsors, agent users, delegated grants) each
    degrade to a note, so a tenant without ``AgentIdentity.Read.All`` still gets
    the tag-based result.
    """
    notes: list[str] = []

    async def optional(label: str, call: Any, default: Any) -> Any:
        try:
            return await call
        except Exception as e:  # noqa: BLE001 — optional enrichment degrades to a note
            notes.append(_note(label, e))
            return default

    try:
        sps = await gc.get_all("/servicePrincipals", params={
            "$select": "id,appId,displayName,tags,createdDateTime,accountEnabled,"
                       "appOwnerOrganizationId",
            "$top": 999})
        by_id = {s["id"]: s for s in sps}
        by_app = {s.get("appId"): s for s in sps if s.get("appId")}
        agents = {s["id"]: s for s in sps if is_agent_tagged(s.get("tags"))}

        identities = await optional(
            "entra agent identity list (needs AgentIdentity.Read.All)",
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
            "entra agent sponsors",
            _related_people(gc, identity_ids,
                            "/servicePrincipals/{id}/microsoft.graph.agentIdentity/sponsors"),
            {})

        delegated: dict[str, list[str]] = {}
        for g in await optional("entra delegated grants",
                                gc.get_all("/oauth2PermissionGrants"), []):
            if g.get("clientId") in ids:
                delegated.setdefault(g["clientId"], []).extend(str(g.get("scope") or "").split())

        agent_user_roles: dict[str, list[str]] = {}
        users = await optional(
            "entra agent users", gc.get_all(AGENT_USER_PATH, params={
                "$select": "id,identityParentId"}), [])
        parent_of = {u["id"]: u.get("identityParentId") for u in users}
        for parent in parent_of.values():
            if parent in ids:
                agent_user_roles.setdefault(parent, [])
        for a in assignments:
            parent = parent_of.get(a.get("principalId"))
            if parent in ids:
                agent_user_roles[parent].append(
                    role_names.get(a.get("roleDefinitionId"), "role"))

        records = parse_entra_agents(
            list(agents.values()), roles, perms, owners,
            sponsors_by_sp=sponsors, delegated_by_sp=delegated,
            agent_user_roles_by_sp=agent_user_roles, blueprints=by_app)
        return records, "; ".join(notes)
    except Exception as e:  # noqa: BLE001
        return [], _note("entra agent identities", e)


async def gather(days: int) -> tuple[list[AgentRecord], list[str]]:
    records: list[AgentRecord] = []
    notes: list[str] = []
    load_platform_env("defender")
    async with GraphClient(PlatformConfig.from_env("DEFENDER")) as gc:
        results = (await collect_defender_agents(gc), await collect_process_signals(gc, days))
        for recs, note in results:
            records += recs
            notes += [note] if note else []
    load_platform_env("entra")
    async with GraphClient(PlatformConfig.from_env("ENTRA")) as gc:
        recs, note = await collect_entra_agents(gc)
        records += recs
        notes += [note] if note else []
    return records, notes


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="reports/agent-inventory",
                    help="directory for the register files")
    ap.add_argument("--days", type=int, default=7, help="look-back window for process signals")
    args = ap.parse_args()
    records, notes = asyncio.run(gather(args.days))
    date = datetime.now(UTC).strftime("%Y-%m-%d")
    csv_path, json_path = write_register(records, Path(args.out), date)
    print(json.dumps(summarize(records), indent=1))
    for n in notes:
        print(f"NOTE: {n}")
    print(f"Register (names inside, owner-readable only): {csv_path} and {json_path}")


if __name__ == "__main__":
    main()
