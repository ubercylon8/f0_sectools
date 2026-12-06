<!-- GENERATED FILE - do not edit. Regenerate with: uv run python scripts/gen_docs.py -->

# `f0-agents` tool reference

Module `f0_agents_mcp.server` · **4 tools** (all read-only) · [server README](../../../servers/agents-mcp/README.md)

## `get_agent_summary`

Call this first for counts: how many AI agents the tenant has and which risk rules fire.

Returns the inventory by kind and source, then one finding per rule that has members.

*No parameters.*

## `list_endpoint_agents`

List the AI tools found on devices, an inventory and not a hunt.

Returns coding agents, chat apps and model runners, highest severity first.
kind is the type of tool; risk is a risk rule to filter by.

| Parameter | Type | Default |
|---|---|---|
| `kind` | `"all"` \| `"coding_agent"` \| `"chat_app"` \| `"model_runner"` \| `"automation"` \| `"other"` | `"all"` |
| `risk` | `"any"` \| `"auto_approve"` \| `"on_server"` \| `"has_tool_servers"` | `"any"` |
| `limit` | `integer` | `25` |

## `list_cloud_agents`

List the tenant's AI agents (agent identities and agent-tagged service principals).

This is not every service principal or application. Highest severity first.
risk is a risk rule to filter by.

| Parameter | Type | Default |
|---|---|---|
| `risk` | `"any"` \| `"unowned"` \| `"privileged"` \| `"tenant_wide_grant"` \| `"idle"` \| `"disabled"` | `"any"` |
| `limit` | `integer` | `25` |

## `get_agent`

Show one AI agent with its complete reach, for an agent_id copied from a list.

agent_id is the id exactly as a list printed it.

| Parameter | Type | Default |
|---|---|---|
| `agent_id` | `string` | *(required)* |
