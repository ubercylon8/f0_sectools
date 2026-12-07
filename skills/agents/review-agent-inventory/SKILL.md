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
- **"N of them"** in a summary title (`Unowned agent: 12, 5 of them with reach`)
  means the second number is part of the first. Report 12 unowned agents, 5 of
  which have reach. Never add the two.
- **reach** is what an agent could do (directory roles, application permissions,
  delegated grants), not what it did. Say "can", not "did". The tool servers an
  agent is connected to are shown too, but they do not make an agent "with reach".
- **not read** in an agent's evidence (roles, permissions, delegated, last sign-in)
  means that read failed, and **unknown** means nothing was looked up (a cloud agent
  known only to Defender). Neither is "none".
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
  the unowned rules but is listed one severity lower, marked `(owner unknown)`. In
  the summary, `owner_unknown: K` says how many of an unowned rule's count are owner
  unknown; when all of them are, the title itself says `(owner unknown)`.
- **"Sponsors not read"** is expected: listing sponsors needs a write-capable
  permission this server does not request, which is why an agent with no owner
  reads owner unknown. Relay it as not collected; do not tell the operator to grant
  that permission.
- **"Permission '...' not granted"** means a read was denied; relay it as what was
  not collected and the permission it needs. **"<what> not read: <cause> —
  temporarily unavailable"** means a read failed for another reason (`error:503`,
  `error:TimeoutError`, or `not_attempted` when the read it depends on failed): say
  it was not collected and can be retried, never that a permission is missing.
- A list ending `Showing N of M` is cut at its limit; say so, do not treat the rows
  as the full set. "This list may be short" means a read behind it failed, and
  "No agents to list: <what> not read" means nothing could be listed: never report
  that as "no agents".
- Nothing here changes anything. Do not offer to disable, delete or remove an agent
  yourself; recommend it, and the operator acts in the platform.

## Verification

Every agent named is in a list or `get_agent` result. Every count matches
`get_agent_summary`. Anything marked "not evaluated", "at least" or "owner unknown"
in a tool result is said the same way in the answer.
