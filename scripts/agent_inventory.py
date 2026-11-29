"""Agent inventory: one local register of every AI agent the tenant can see.

Usage:
    uv run python scripts/agent_inventory.py [--out reports/agent-inventory] [--days 7]

Read-only. Three sources, each of which degrades to a note if it is unavailable:

  * defender_agents   Defender advanced hunting ``AgentsInfo`` — agents discovered
                      on endpoints (coding agents, chat apps, model runners), with
                      their configured tool (MCP) servers and auto-approve setting.
  * entra             Service principals tagged as agents by Copilot Studio,
                      Foundry or Entra Agent ID, with the directory roles and
                      Microsoft Graph application permissions they hold.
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


def _platform_from_tags(tags: list[str]) -> str:
    for t in tags:
        if str(t).lower().startswith("agentcreatedby:"):
            return str(t).split(":", 1)[1]
    if any("power-virtual-agents" in str(t).lower() for t in tags):
        return "CopilotStudio"
    return "EntraAgentID"


def parse_entra_agents(
    sps: list[dict[str, Any]],
    roles_by_sp: dict[str, list[str]],
    perms_by_sp: dict[str, list[str]],
    owners_by_sp: dict[str, list[str]],
) -> list[AgentRecord]:
    out: list[AgentRecord] = []
    for sp in sps:
        tags = sp.get("tags") or []
        if not is_agent_tagged(tags):
            continue
        sid = str(sp.get("id") or "")
        reach = [f"role:{r}" for r in sorted(roles_by_sp.get(sid, []))]
        reach += [f"permission:{p}" for p in sorted(perms_by_sp.get(sid, []))]
        owners = owners_by_sp.get(sid) or []
        out.append(AgentRecord(
            source="entra",
            kind="cloud_agent",
            product=str(sp.get("displayName") or ""),
            platform=_platform_from_tags(tags),
            agent_id=sid,
            owner="; ".join(owners) if owners else "unowned",
            device="",
            device_type="Cloud",
            identity=str(sp.get("appId") or ""),
            auto_approve="unknown",
            reach="; ".join(reach),
            reach_count=len(reach),
            last_seen=str(sp.get("createdDateTime") or ""),
            notes="created date shown; sign-in activity not collected",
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
    return {
        "total": len(records),
        "by_source": dict(Counter(r.source for r in records)),
        "by_kind": dict(Counter(r.kind for r in records)),
        "local_products": dict(Counter(r.product for r in local).most_common(25)),
        "cloud_platforms": dict(Counter(r.platform for r in records if r.source == "entra")),
        "auto_approve_true": sum(r.auto_approve == "true" for r in records),
        "with_tool_servers": sum(1 for r in local if r.reach_count),
        "on_servers": sum(r.device_type == "Server" for r in records),
        "cloud_unowned": sum(r.source == "entra" and r.owner == "unowned" for r in records),
        "cloud_with_roles_or_permissions": sum(
            r.source == "entra" and r.reach_count > 0 for r in records),
        "distinct_owners": len({r.owner for r in local if r.owner != "unknown"}),
        "distinct_devices": len({r.device for r in local if r.device}),
    }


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
        writer.writerows(rows)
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


async def collect_entra_agents(gc: Any) -> tuple[list[AgentRecord], str]:
    try:
        sps = await gc.get_all("/servicePrincipals", params={
            "$select": "id,appId,displayName,tags,createdDateTime", "$top": 999})
        tagged = [s for s in sps if is_agent_tagged(s.get("tags"))]
        ids = {s["id"] for s in tagged}

        role_names = {d["id"]: d.get("displayName", "role") for d in
                      await gc.get_all("/roleManagement/directory/roleDefinitions")}
        roles: dict[str, list[str]] = {}
        for a in await gc.get_all("/roleManagement/directory/roleAssignments"):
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

        owners: dict[str, list[str]] = {}
        for sid in ids:
            page = await gc.get(f"/servicePrincipals/{sid}/owners",
                                params={"$select": "userPrincipalName,displayName"})
            owners[sid] = [str(o.get("userPrincipalName") or o.get("displayName"))
                           for o in page.get("value") or []]
        return parse_entra_agents(tagged, roles, perms, owners), ""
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
