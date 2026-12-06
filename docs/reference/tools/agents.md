<!-- GENERATED FILE - do not edit. Regenerate with: uv run python scripts/gen_docs.py -->

# `f0-agents` tool reference

Module `f0_agents_mcp.server` · **4 tools** (all read-only) · [server README](../../../servers/agents-mcp/README.md)

## `get_agent_summary`

Count the tenant's AI agents by kind and source, and how many each risk rule matches.

Counts only: it does not list the agents.
The two list tools show which agents.

*No parameters.*

Used by skills: [`review-agent-inventory`](../../../skills/agents/review-agent-inventory/SKILL.md)

## `list_endpoint_agents`

List the AI tools found on devices, an inventory and not a hunt.

Highest severity first. kind is the type of tool. risk keeps agents that run tools
without asking their user (auto_approve), are on a server (on_server), or are
connected to tool servers (has_tool_servers).

| Parameter | Type | Default |
|---|---|---|
| `kind` | `"all"` \| `"coding_agent"` \| `"chat_app"` \| `"model_runner"` \| `"automation"` \| `"other"` | `"all"` |
| `risk` | `"any"` \| `"auto_approve"` \| `"on_server"` \| `"has_tool_servers"` | `"any"` |
| `limit` | `integer` | `25` |

Used by skills: [`review-agent-inventory`](../../../skills/agents/review-agent-inventory/SKILL.md)

## `list_cloud_agents`

List the tenant's AI agents in Entra (agent identities and agent-tagged service
principals), all of them or only those one risk rule matches.

Not every service principal or application. risk keeps agents with no owner (unowned),
a privileged role or permission that could take over the tenant (privileged),
a tenant-wide grant (tenant_wide_grant), 90 days without sign-in while holding roles,
permissions or grants (idle), or disabled.

| Parameter | Type | Default |
|---|---|---|
| `risk` | `"any"` \| `"unowned"` \| `"privileged"` \| `"tenant_wide_grant"` \| `"idle"` \| `"disabled"` | `"any"` |
| `limit` | `integer` | `25` |

Used by skills: [`review-agent-inventory`](../../../skills/agents/review-agent-inventory/SKILL.md)

## `get_agent`

Show one AI agent with its complete reach, for an agent_id copied from a list.

agent_id is the id exactly as a list printed it.

| Parameter | Type | Default |
|---|---|---|
| `agent_id` | `string` | *(required)* |

Used by skills: [`review-agent-inventory`](../../../skills/agents/review-agent-inventory/SKILL.md)
