# f0-agents-mcp

Read-only [Model Context Protocol](https://modelcontextprotocol.io) server for
the **AI agents a Microsoft tenant shows**: AI tools found on devices (Defender's
agent table and process signals) and cloud agents (Entra agent identities and
agent-tagged service principals), built on `f0-sectools-core`. One snapshot is
collected through Microsoft Graph, kept for five minutes and shared by all four
tools.

## Tools (all read-only)

| Tool | Reads | Permission |
|------|-------|------------|
| `get_agent_summary` | the snapshot: counts by kind and source, one finding per risk rule with members | all of the below |
| `list_endpoint_agents` | `AgentsInfo` and process events, by advanced hunting | `ThreatHunting.Read.All` |
| `list_cloud_agents` | service principals, agent identities, roles, grants, sign-ins | `Application.Read.All`, `AgentIdentity.Read.All`, `RoleManagement.Read.Directory`, `DelegatedPermissionGrant.Read.All`, `AuditLog.Read.All` |
| `get_agent` | one agent from either list, with its complete reach | same as the lists |

`risk` is a closed enum on each list tool; for each rule the summary's count
equals the number of agents the matching `risk` value lists. A rule whose input
was not read is reported as not evaluated, never as zero. Every tool is
**permission-aware**: a missing permission becomes a posture finding naming it.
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

Built, not yet live-validated. When `.env.agents` exists, the smoke command
prints counts and finding types only (`--show-names` adds names):

```bash
uv run python scripts/live_smoke_agents.py
```
