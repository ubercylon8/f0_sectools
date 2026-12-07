"""Agent record model and the parsers that turn platform rows into records."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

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
                      "gemini code", "qwen code", "opencode", "cursor", "aider")),
    ("model_runner", ("ollama", "lm studio", "ai studio", "ai foundry", "ai toolkit")),
    ("chat_app", ("desktop", "chatgpt", "perplexity", "claude")),
    ("automation", ("n8n", "agent framework", "mcp server", "local chat ui")),
)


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
    created: str = ""
    last_sign_in: str = ""  # "" not read, "never" read and absent, else an ISO time
    tenant_wide_grant: str = "unknown"  # "true", "false" or "unknown"
    entra_agent_id: str = ""


def classify_product(name: str) -> str:
    low = (name or "").lower()
    for kind, needles in _KIND_RULES:
        if any(n in low for n in needles):
            return kind
    return "other"


# The value Defender's agent table writes in ``Platform`` for a tool found on a
# device (Microsoft Learn, "Discover local AI agents"); compared without case.
_LOCAL_PLATFORM = "localagents"


def is_local_platform(platform: str) -> bool:
    """True when Defender's ``Platform`` column marks the row as a local agent."""
    return (platform or "").strip().lower() == _LOCAL_PLATFORM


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


NAME_CAP = 120
_NPM = re.compile(r"^@[\w.-]+/[\w.-]+(@[\w.\-+]+)?$")


def _safe_name(name: str) -> str:
    """A tool server's display name, with no query, fragment, path, flag or credentials.

    Fail-closed and lossy by design: no URL parsing, so nothing can skip the
    stripping. In order:

    1. cut at the first ``?`` or ``#``;
    2. a name containing ``://`` keeps its scheme and ``host[:port]`` only (the
       userinfo before an ``@`` and the whole path are dropped: a path can hold a
       key); an npm package name (``@scope/pkg`` or ``@scope/pkg@version``) is
       kept; any other name keeps only what follows the last ``@`` in every ``/``
       segment;
    3. every ``;`` is removed (reach items are ``"; "``-joined, so a name must
       never read as a second item such as a role);
    4. the name is cut at the first whitespace-separated token that starts with
       ``-`` or contains ``=`` (a flag or an assignment can carry a secret);
       nothing left gives ``unnamed``;
    5. capped at ``NAME_CAP`` characters.

    A display name losing a part is acceptable; a credential surviving is not.
    """
    name = re.split(r"[?#]", name, maxsplit=1)[0]
    if "://" in name:
        scheme, _, rest = name.partition("://")
        name = f"{scheme}://{rest.split('/', 1)[0].rpartition('@')[2]}"
    elif not _NPM.match(name.strip()):
        name = "/".join(seg.rpartition("@")[2] for seg in name.split("/"))
    kept: list[str] = []
    for token in name.replace(";", "").split():
        if token.startswith("-") or "=" in token:
            break
        kept.append(token)
    return " ".join(kept)[:NAME_CAP].strip() or "unnamed"


def _server_names(items: Any) -> list[str]:
    """Tool-server names from a list of server objects, a name-keyed object, or JSON
    text holding either. Any other shape gives no names. Name only: commandArgs
    may hold secrets; a URL name may too."""
    items = _as_obj(items)
    if isinstance(items, dict):
        items = [items] if "name" in items else [{"name": k} for k in items]
    if not isinstance(items, list):
        return []
    names = []
    for item in items:
        obj = _as_obj(item)
        if isinstance(obj, dict) and obj.get("name"):
            names.append(_safe_name(str(obj["name"])))
    return names


def _flag(value: Any) -> str:
    low = str(value).strip().lower()
    return low if low in ("true", "false") else "unknown"


def is_deleted_row(row: dict[str, Any]) -> bool:
    """True for an agent-table row the table marks as deleted (the case is ignored)."""
    return str(row.get("LifecycleStatus") or "").lower() == "deleted"


def _defender_row(row: dict[str, Any]) -> AgentRecord | None:
    """One agent-table row as a record; None for a deleted agent."""
    if is_deleted_row(row):
        return None
    raw = _as_obj(row.get("RawAgentInfo")) or {}
    raw = raw if isinstance(raw, dict) else {}
    meta = _as_obj(raw.get("localAgentMetadata")) or {}
    meta = meta if isinstance(meta, dict) else {}
    servers = _server_names(raw.get("mcpServers")) + _server_names(meta.get("localMcps"))
    servers = sorted(set(servers))
    # Microsoft documents the column as AgentName; the first live run saw Name.
    name = str(row.get("Name") or row.get("AgentName") or "")
    owner = str(meta.get("upn") or meta.get("accountName") or "unknown")
    return AgentRecord(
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
        entra_agent_id=str(row.get("EntraAgentId") or ""),
    )


def parse_defender_rows(rows: list[Any]) -> tuple[list[AgentRecord], int]:
    """Agent-table rows as records, one row at a time, and how many were skipped.

    A row that is not an object, or whose shape our parser cannot read, is
    skipped and counted instead of losing the whole table.
    """
    out: list[AgentRecord] = []
    skipped = 0
    for row in rows:
        try:
            rec = _defender_row(row) if isinstance(row, dict) else None
        except Exception:  # noqa: BLE001 — one odd row must not lose the others
            rec, skipped = None, skipped + 1
        else:
            skipped += 0 if isinstance(row, dict) else 1
        if rec is not None:
            out.append(rec)
    return out, skipped


def parse_defender_agents(rows: list[Any]) -> list[AgentRecord]:
    """``parse_defender_rows`` without the skipped count."""
    return parse_defender_rows(rows)[0]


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
    if not people:
        return "unowned"
    shown = "; ".join(p[:_PERSON_CAP] for p in people[:_PEOPLE_CAP])
    if len(people) > _PEOPLE_CAP:
        shown += f"; +{len(people) - _PEOPLE_CAP} more"
    return shown


# Bounds on the owner string: a few names, each of a sensible length.
_PEOPLE_CAP, _PERSON_CAP = 5, 50


def _status(account_enabled: Any) -> str:
    if account_enabled is None:
        return "unknown"
    return "active" if account_enabled else "disabled"


def parse_entra_agents(
    sps: list[dict[str, Any]],
    roles_by_sp: dict[str, list[str]],
    perms_by_sp: dict[str, list[str]],
    owners_by_sp: dict[str, list[str]] | None,
    *,
    owners_unread: frozenset[str] = frozenset(),
    sponsors_by_sp: dict[str, list[str]] | None = None,
    delegated_by_sp: dict[str, list[str]] | None = None,
    agent_user_roles_by_sp: dict[str, list[str]] | None = None,
    blueprints: dict[str, dict[str, Any]] | None = None,
    tenant_wide_sps: set[str] | None = None,
    last_sign_in_by_app: dict[str, str] | None = None,
) -> list[AgentRecord]:
    """Keep principals that are agents: an Entra agent identity, or agent-tagged.

    ``tenant_wide_sps`` is the principals holding an AllPrincipals grant, or None
    when grants were not read. ``last_sign_in_by_app`` maps appId to the newest
    sign-in time, or is None when sign-in activity was not read. ``owners_by_sp``
    is None when the owner read failed; ``owners_unread`` names the principals
    whose own owner call failed. Either way such an agent's owner is "unknown"
    unless a sponsor was read. An agent with no ``appId`` cannot be joined to
    sign-in activity, so its ``last_sign_in`` is "" (not read), never "never".
    """
    owners_unknown = owners_by_sp is None
    owners_by_sp = owners_by_sp or {}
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
        notes = ["created date shown"]
        if last_sign_in_by_app is None:
            notes[0] += "; sign-in activity not collected"
        if blueprint_id:
            blueprint = blueprints.get(str(blueprint_id))
            platform = blueprint_label(blueprint)
            if platform == "tenant blueprint" and blueprint:
                notes.append(f"blueprint: {blueprint.get('displayName')}")
        else:
            platform, creator = _platform_from_tags(tags)
            if creator:
                notes.append(f"creator tag: {creator}")
        owner = accountable_party(owners_by_sp.get(sid) or [], sponsors_by_sp.get(sid) or [])
        if owner == "unowned" and (owners_unknown or sid in owners_unread):
            owner = "unknown"
        app_id = str(sp.get("appId") or "")
        out.append(AgentRecord(
            source="entra",
            kind="cloud_agent",
            product=str(sp.get("displayName") or ""),
            platform=platform,
            agent_id=sid,
            owner=owner,
            device="",
            device_type="Cloud",
            identity=app_id,
            auto_approve="unknown",
            reach="; ".join(reach),
            reach_count=len(reach),
            last_seen=str(sp.get("createdDateTime") or ""),
            notes="; ".join(notes),
            status=_status(sp.get("accountEnabled")),
            created=str(sp.get("createdDateTime") or ""),
            last_sign_in=(
                "" if last_sign_in_by_app is None or not app_id
                else last_sign_in_by_app.get(app_id, "never")),
            tenant_wide_grant=(
                "unknown" if tenant_wide_sps is None
                else ("true" if sid in tenant_wide_sps else "false")),
        ))
    return out


def parse_process_signals(rows: list[Any]) -> list[AgentRecord]:
    """Process-signal rows as records; a row that is not an object is skipped."""
    rows = [r for r in rows if isinstance(r, dict)]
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
