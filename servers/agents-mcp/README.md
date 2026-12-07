# f0-agents-mcp

Read-only [Model Context Protocol](https://modelcontextprotocol.io) server for
the **AI agents a Microsoft tenant shows**: AI tools found on devices (Defender's
agent table and process signals) and cloud agents (Entra agent identities and
agent-tagged service principals), built on `f0-sectools-core`. One snapshot is
collected through Microsoft Graph, kept for five minutes and shared by all four
tools. Owners and sponsors are read in batches of 20, so a tenant with a few
hundred agents costs tens of Graph calls where it cost two per agent.

## Tools (all read-only)

| Tool | Reads | Permission |
|------|-------|------------|
| `get_agent_summary` | the snapshot: counts by kind and source, one finding per risk rule with members | all of the below |
| `list_endpoint_agents` | `AgentsInfo` and process events, by advanced hunting | `ThreatHunting.Read.All` |
| `list_cloud_agents` | service principals, agent identities, roles, grants, agent users, sign-ins | `Application.Read.All`, `AgentIdentity.Read.All`, `RoleManagement.Read.Directory`, `DelegatedPermissionGrant.Read.All`, `User.Read.All` (agent users; to verify), `AuditLog.Read.All` |
| `get_agent` | one agent from either list, with its complete reach | same as the lists |

`risk` is a closed enum on each list tool. For each rule the summary's count equals
the number of agents the matching `risk` value lists, except the two subset rules
("Unowned agent with reach", "Self-approving agent on a server"): they have no
`risk` value of their own, and their members are the first rows of the parent
list the summary names (`unowned`, `auto_approve`). A subset is part of its
parent's count, and the parent's title says so (`Unowned agent: 12, 5 of them
with reach`). A rule whose input was not
read is reported as not evaluated, never as zero; a count whose input was partly
missing says "at least". Every tool is **permission-aware**: a denied read becomes
a posture finding naming the permission, any other failed read says "not read"
with its cause (a status code or error type, never a message).
Full parameter details: [generated tool reference](../../docs/reference/tools/agents.md).

## Configuration

Copy `.env.agents.example` to `.env.agents` and fill in the three variables. The
example holds the permission table. Reading an agent identity's sponsors needs a
write-capable permission that is deliberately not requested; without it an agent
with no owner is reported as "owner unknown".

## Run

```bash
uv run f0-agents-mcp   # stdio MCP server
```

## Live validation

✅ Live-validated against a real tenant, both halves (Entra and Defender). The
smoke command prints counts and finding types only (`--show-names` adds names):

```bash
uv run python scripts/live_smoke_agents.py
```
