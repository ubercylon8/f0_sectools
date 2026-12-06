---
name: review-agent-inventory
description: Review the AI agents on devices and in the tenant
version: 1.0.0
metadata:
  hermes:
    tags: [security, agents, ai, entra, defender, inventory, security-engineering]
    category: security
---

# Review the AI Agent Inventory

## When to Use

The user wants to know **which AI agents run in the environment and which are a
risk** — e.g. "what AI agents do we have", "which agents can take over the tenant",
"who owns our cloud agents", "are any coding agents approving their own actions on
servers". Uses the **f0_sectools Agents** MCP server (read-only). It is an
inventory: it lists what the tenant shows, it does not look for misuse.

## Tools

Base tool names (runtime may prefix): `get_agent_summary`, `list_endpoint_agents`,
`list_cloud_agents`, `get_agent`. All read-only; there is no write action.

## Procedure

Start with `get_agent_summary`. It returns counts only: the agents by kind and
source, then one finding per risk rule with how many agents match and the list call
that shows them. Every number in your answer comes from it. Never add up or count
list rows: a list is capped, and a capped list ends with a line such as
`Showing 5 of 12 — narrow the filter or raise limit (max 100) to see more.` where 12
is that list's own count of matching agents.

Then read the members of each **high** rule that has any, with the call the summary
names: `list_cloud_agents` with `risk` for the cloud rules (`unowned`,
`privileged`), `list_endpoint_agents` with `risk` (`auto_approve`) for the endpoint
rule. Lists are ordered highest severity first. Call `get_agent` with an `agent_id`
copied exactly from a list only for an agent whose full reach the answer must spell
out. Do not walk the whole inventory; medium and info rules get one line each from
the summary.

What the values mean:

- **auto-approve** is an agent that runs its tools without asking its user. On a
  server, nobody is watching those runs.
- **owner** is the person responsible; a sponsor counts as an owner for the unowned
  rules. `unowned` means no owner and no sponsor were found.
- **reach** is what an agent could do (roles, application permissions, delegated
  grants, tool servers it is connected to), not what it did. Say "can", not "did".
- A row from a **process signal** (id starting `proc-`, confidence low) is a lead:
  a process that looks like an AI tool. Say it needs verifying, not that it is
  inventory.

A good answer holds: the totals from the summary; each high finding by agent (id,
name, and the reach or setting that put it there); what was not collected; and one
next step per high finding, written as a recommendation for the operator.

## Discipline

- Report only what the tools return; do not invent agents, owners or reach.
- Say plainly what was not read, exactly as the tool says it (below).

## Pitfalls

- **"not evaluated"** means a rule's input could not be read, so nothing is known
  about it. It is not zero. Say it as "not evaluated" and name what was not read.
- **"at least N"** in a title means a read behind the count failed, so the true
  count may be higher. Quote it as "at least N", never as exactly N.
- **Owner unknown** (also `unknown (sponsors not read)`) means the owner or sponsor
  could not be read. Do not call that agent unowned. Such an agent still counts in
  the unowned rules but is listed one severity lower, marked `(owner unknown)`.
- "Permission not granted" posture findings say which read is missing; relay them
  as what was not collected.
- A list ending `Showing N of M` is cut at its limit; say so, do not treat the rows
  as the full set. "This list may be short" means a read behind it failed.
- Nothing here changes anything. Do not offer to disable, delete or remove an agent
  yourself; recommend it, and the operator acts in the platform.

## Verification

Every agent named is in a list or `get_agent` result. Every count matches
`get_agent_summary`. Anything marked "not evaluated", "at least" or "owner unknown"
in a tool result is said the same way in the answer.
