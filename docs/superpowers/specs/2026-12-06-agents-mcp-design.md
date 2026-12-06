# Design: an agent-inventory server (`agents-mcp`)

**Status:** approved by the operator on 2026-12-06, with the designer's three
picks below accepted as written. Nothing is built.
**Date:** 2026-12-06
**Plan:** `docs/superpowers/plans/2026-12-06-agents-mcp.md`

## Intent and why

An operator should be able to ask, from the runtime, *what AI agents do we have,
who answers for each one, what can it reach, and which ones run unchecked*.

Today only a script answers that: `scripts/agent_inventory.py` writes a CSV and a
JSON register under `reports/`. No MCP tool exposes the data. A model can reach
part of the endpoint half through `run_hunting_query` by writing KQL, which is the
pattern this library exists to avoid, and it cannot reach the cloud half at all.

The sister project `f0_posture` measures the same ground as controls (an
accountable person for every agent, non-human identities that can take over the
tenant, guardrails on agents). Its agent rules were ported from this repository's
script. This design gives the same answers to a model, as findings.

## Decisions the operator approved

The operator said "start" without choosing between the options below, so the
design took the designer's pick for each. The operator then approved the design
as written.

1. **Where the tools live.** Pick: a new server (see Approaches).
2. **How far "usage" goes.** Pick: the inventory the script already reads, plus
   each cloud agent's last sign-in. Real usage (who talked to which Copilot agent,
   how often, about what) is a different set of APIs with a different privacy
   weight, and gets its own design.
3. **Whether to read sponsors.** Reading them needs a write permission (see
   Credentials). Pick: do not grant it; report "owner unknown" where it matters.

## Goals

- A read-only server, `servers/agents-mcp/` (`f0-agents`), with four tools.
- The same reads and the same rules as `scripts/agent_inventory.py`, plus three
  things the script does not have today: service-principal sign-in activity, the
  consent type of each delegated grant (the script keeps only the scope), and the
  takeover lists below.
- Every join and every count done in code. The model gets one finding per agent
  with its owner, its reach and its risk flags already attached.
- The script keeps working and imports the shared code, so there is one copy of
  the rules.
- One skill that says what the values mean and what a good answer contains.

## Non-goals

- **Real usage:** Copilot interaction history, usage reports, prompts. Own design.
- **`f0_posture` controls 23 and 30.** They need a register of who can reach
  sensitive data and which servers hold it. That register lives in `f0_posture`.
- **Any write.** No disabling, deleting or changing an agent.
- **A history.** The server reports what the tenant shows now. Trends belong to
  `f0_posture`, which keeps a store.

## Anti-goals

- An MCP server's command arguments in any output. They routinely carry API keys;
  only the server's name is kept, as the script does today.
- A tool that takes KQL or any other query text.
- A server that loads another platform's credential file to save the operator a
  step (Critical Rule 7).
- Tenant names, agent names or device names in eval scenarios or tests. All
  fixture data is invented.

## Constraints

- The nine Critical Rules in `CLAUDE.md`.
- At most about eight tools per server, flat arguments, short closed enums,
  bounded output (25 by default).
- Every tool returns findings, through the redaction layer and `guarded_tool`.
- A call against the live tenant needs the operator's go-ahead each time.
- The operator creates the app registration and grants admin consent. Nobody else
  can, and no file under `.env*` is read, created or printed by the builder.
- Any tool or skill change needs `uv run python scripts/gen_docs.py` rerun and
  committed.
- Routing is judged against placebo controls (`evals/routing_controls.py`), not
  against a single before-and-after pass. The pilot showed the old one-run rule
  cannot tell a new tool from a neutral one.

## Approaches

**A. A new server, `agents-mcp`, with its own `.env.agents`. (Picked.)**
One server answers one question. The summary across endpoint and cloud agents is
computed in code, because one process holds both halves. Defender stays at eight
tools and Entra at four. Cost: a tenth server to wire into four runtimes, a
credential file for the operator to fill in, and four more tools in the combined
list (59 to 63), which moves borderline routing tasks whatever the tools are.

**B. Split by platform:** cloud agents in `entra-mcp`, endpoint agents in
`defender-mcp`. No new credential file. But Defender is already at eight tools,
so the endpoint tool would be a ninth or would have to replace one. And "how many
agents do we have, and which matter" would need the model to add two servers'
results together, which is the kind of join this library moves into code.

**C. A tool that reads the register the script wrote.** Cheapest: no live call in
the tool. But the answer is as old as the last manual run, the register sits in
the git-ignored `reports/` folder with names in it, and a tool whose source is a
local file is a pattern no other server has.

## The server

### Credentials

`.env.agents`, loaded with `load_platform_env("agents")`, holding
`AGENTS_TENANT_ID`, `AGENTS_CLIENT_ID` and `AGENTS_CLIENT_SECRET`. The server
loads no other file.

The app registration needs read permissions that today are spread across the
Defender and Entra registrations. "Documented" below means Microsoft Learn was
read on 2026-12-06; the rest is what the script's reads imply. All of it is
checked again in the live test.

| Read | Application permission | Source |
|---|---|---|
| `AgentsInfo` and process events by advanced hunting | `ThreatHunting.Read.All` | in use today |
| Service principals, owners, app-role assignments | `Application.Read.All` | in use today |
| Directory role definitions and assignments | `RoleManagement.Read.Directory` | to verify |
| Agent identities and their owners | `AgentIdentity.Read.All` | documented |
| Agent users | to verify | |
| Delegated permission grants | `DelegatedPermissionGrant.Read.All` | to verify |
| Service-principal sign-in activity (beta endpoint) | `AuditLog.Read.All` | documented |
| **Agent identity sponsors** | **`AgentIdentity.ReadWrite.All`** | documented |

**Sponsors need a write permission.** Microsoft documents no read-only
application permission for listing an agent identity's sponsors. This design does
not ask for it: a read-only server should not hold a permission that can change
agent identities. Without it the sponsor read degrades, and the rules below treat
"no owner, sponsors not read" as *owner unknown*, not as *unowned*. The operator
can grant the permission knowingly; the server then reads sponsors and reports
*unowned* with confidence. This is decision 3 for the operator.

The operator may put an existing registration's values in `.env.agents` if that
registration has these permissions. That is the operator's choice; the server
still reads only its own file.

Each optional read degrades to a posture finding that names the missing
permission, as the script does with notes. A tenant without
`AgentIdentity.Read.All` still gets the tag-based cloud agents. A tenant without
sign-in activity gets agents with "last sign-in: not collected".

### Tools

All four are read-only.

1. **`get_agent_summary()`**. Counts, and one finding per risk rule that has
   members. The first finding is the inventory: how many agents, by kind and by
   source. Each risk finding gives the count, the severity, and the exact
   list-tool call that shows its members. No names of people or devices.
2. **`list_endpoint_agents(kind="all", risk="any", limit=25)`**. Agents found on
   endpoints. `kind`: `all`, `coding_agent`, `chat_app`, `model_runner`,
   `automation`, `other`. `risk`: `any`, `auto_approve`, `on_server`,
   `has_tool_servers`. One finding per agent: product, owner, device, device type,
   auto-approve, tool-server names, last seen.
3. **`list_cloud_agents(risk="any", limit=25)`**. Entra agent identities and
   agent-tagged service principals. `risk`: `any`, `unowned`, `privileged`,
   `tenant_wide_grant`, `idle`, `disabled`. One finding per agent: platform, owner
   or sponsor, status, directory roles, Graph permissions, delegated scopes, last
   sign-in.
4. **`get_agent(agent_id)`**. One agent from either list, with its complete reach.
   The lists cap each agent's reach at five items with "+N more"; this tool shows
   up to fifty.

`automation` rows (n8n, agent frameworks, standalone MCP servers) come from
process command lines, not from Defender's agent table. Each carries a "matched on
process command line; verify before acting" note and low confidence, as in the
script. The process query runs with every collection (amended when the plan was
written: one snapshot is simpler than a lazy half, and the five-minute cache
makes the saving small). The live test measures it; if it is slow it moves to its
own half.

How the lists behave:

- `risk="any"` means every agent, not only those a rule matches. A list is sorted
  first and cut second, so the first page always holds the highest severities.
- For each rule, the count in the summary equals the number of agents the
  matching `risk` value lists.
- `get_agent` takes the id exactly as a list printed it: Defender's agent id for
  an endpoint agent, the object id for a cloud agent. A process-signal row gets a
  short synthetic id, `proc-` plus eight hex characters of a hash, so that no
  account or device name becomes an id the model has to retype. An id that
  matches nothing returns one posture finding saying so.
- For an endpoint agent, "complete reach" is its tool-server names and declared
  tools.

### Finding shape

- `source`: `agents`. `finding_type`: `risk` when a risk rule fires for the agent,
  `posture` otherwise and for the summary and degradation notes.
- `entity`: kind `service_principal` and the object id for a cloud agent; kind
  `app` and the agent id for an endpoint agent, with the product as its name.
- `evidence`: flat keys. Endpoint: `agent_kind`, `owner`, `device`, `device_type`,
  `auto_approve`, `tool_servers`, `last_seen`. Cloud: `platform`, `owner`,
  `status`, `roles`, `permissions`, `delegated`, `last_sign_in`, `created`.
- `recommended_action`: one sentence per risk rule. Never a gated action.

**Names reach the model.** Owner sign-in names and device names are in the
evidence, as they are in every other server here (`list_risky_users` returns
sign-in names, Defender returns host names). The model is local, and "who owns
this agent" cannot be answered without the name. This differs from the script,
whose standard output is counts only: that contract exists because its output may
be pasted into a conversation with a cloud model, and it stays as it is. Secrets
are still stripped by the redaction layer.

### Rules in code

These have one right answer once the policy is chosen, so they are code. The
policy itself is the operator's. The defaults below follow `f0_posture`.

| Rule | Members | Severity |
|---|---|---|
| Unowned, with reach | cloud agent with no owner and no sponsor, and at least one role, permission or grant | high |
| Can take over the tenant | cloud agent holding a role or Graph permission on the takeover list (`f0_posture` control 15's list, copied) | high |
| Self-approving on a server | endpoint agent with auto-approve on, on a device of type Server | high |
| Unowned | cloud agent with no owner and no sponsor | medium |
| Tenant-wide grant | cloud agent with a delegated grant whose consent covers all principals | medium |
| Self-approving | endpoint agent with auto-approve on | medium |
| On a server | endpoint agent on a device of type Server | medium |
| Idle with reach | cloud agent with reach and no sign-in for 90 days | medium |
| Disabled | cloud agent whose principal is disabled | info |

An agent's severity is the highest rule it matches. Lists are sorted by severity,
then by last seen, newest first, and say "showing M of N" when cut.

**The takeover lists**, kept as constants in `rules.py`. They are `f0_posture`'s
starting lists, which its own design says the team has not yet agreed:

- Directory roles, matched by display name as `f0_posture` does: Global
  Administrator, Privileged Role Administrator, Privileged Authentication
  Administrator, Security Administrator, Conditional Access Administrator, Hybrid
  Identity Administrator, Application Administrator, Cloud Application
  Administrator.
- Graph application permissions: `RoleManagement.ReadWrite.Directory`,
  `AppRoleAssignment.ReadWrite.All`, `Application.ReadWrite.All`,
  `Domain.ReadWrite.All`.

A role held by an agent's own user account counts as held by the agent.

**Idle** means the agent was created more than 90 days ago and has no sign-in in
the last 90 days. An agent that has never signed in says "never signed in". A
newer agent is not idle.

**A rule whose input was not read is not evaluated.** If sign-in activity could
not be read there is no idle count, and the summary carries a posture finding
that says "idle: not evaluated, sign-in activity not read". The same holds for
tenant-wide grants without the grants read. No rule reports zero, or a member,
from data it did not have.

An owner counts as accountable when the agent has an owner **or** a sponsor, and
the finding says which. That is the script's current default and a policy choice.
When sponsors were not read, an agent with no owner is reported as *owner
unknown*: it is listed under `risk="unowned"` with that wording, one severity
step lower, and the summary says sponsors were not read.

### One agent, one finding

Defender's `AgentsInfo` table is no longer endpoint-only. Microsoft documents it
as the inventory for Copilot Studio, Foundry, Copilot, third-party and
endpoint-discovered agents, and gives each row an `EntraAgentId` when the agent
has an Entra identity. The script reads every row as an endpoint agent, which was
right for what the table held when it was written.

The package fixes that while the code moves:

- A row with endpoint metadata (a device) is an endpoint agent.
- A row with an `EntraAgentId` that matches a collected Entra identity is merged
  into that cloud agent's finding. It adds what only Defender knows (declared
  tools, tool servers, lifecycle status) and is not counted twice.
- Any other row is a cloud agent known to Defender only, listed by
  `list_cloud_agents` with its platform and "no Entra identity found".

Two columns never leave the server: `Instructions` (the agent's system prompt)
and any credential configuration inside `McpServers`.

`AgentsInfo` also carries an `ObservabilityId`, which Microsoft describes as the
key to an agent's usage and activity data in Agent 365. It is kept in the record
and not used. It is where a later design for real usage would start.

### One collection, shared by the four tools

The cloud half costs many Graph calls: every service principal, every role
assignment, and one small call per agent for owners. Doing that on each tool call
would make "summary, then list, then one agent" three slow calls.

The server collects once and keeps the result in memory for five minutes. Every
finding carries `observed_at` set to the collection time, and the summary says
when the data was collected. Nothing is written to disk. A collection in which
some reads failed is kept the same way, with its notes. A call after the five
minutes, or after a restart, collects again, whichever tool it is.

The sign-in read is on Microsoft's beta endpoint. `GraphClient` has one base URL,
so that call uses an absolute URL, as the Purview server already does.

How long one collection takes on a real tenant is not known. It is measured in the
live test. If it is over about twenty seconds, the two halves are collected
separately so that an endpoint question does not wait for the directory.

### Code layout

```
servers/agents-mcp/
  f0_agents_mcp/
    records.py     # AgentRecord, classification, parsing (moved from the script)
    collect.py     # the Graph and hunting reads (moved from the script)
    rules.py       # the table above
    tools.py       # the four tools: records -> findings
    errors.py      # Graph errors -> findings
    server.py      # registration, guarded_tool
  tests/
```

`scripts/agent_inventory.py` keeps its command line, its register files, its
privacy contract and its two credential files (`.env.defender` and `.env.entra`),
so an operator's working setup does not break. The collectors take a client as an
argument: the script passes its two clients, the server passes its one. The
script's summary keeps its present counts. Its tests move with the code they
cover.

## The skill

`skills/agents/review-agent-inventory/SKILL.md`, in the current skill format. It
carries what the tools cannot: what auto-approve means, why an owner and a sponsor
differ, why a process-signal row is a lead and not a fact, what "reach" lets an
agent do, and what the answer must contain (counts from the summary, the high
findings by name, and what was not collected).

## Evals

- `evals/agents/tasks.yaml`: about ten tasks that pin the arguments (`risk`,
  `kind`), including confusers against `list_privileged_role_assignments` (Entra)
  and `hunt` (Defender).
- The combined registry eval, on Inkling and Qwen4, with and without the four
  tools, and with four neutral tools in their place.
- One multi-step scenario for the skill, scored by the answer eval for names and
  numbers no tool returned.

## Order of work

1. Move the script's code into the package; the script imports it. No behaviour
   change. Tests pass before and after.
2. Rules and tools, each with contract tests against a fake client first. This
   includes the three new reads and the `AgentsInfo` merge.
3. Server, runtime wiring (Hermes, pi, opencode, the generic example), generated
   docs, the tables in `CLAUDE.md` and the README.
4. Routing evals with controls.
5. Live test, on the operator's go-ahead, once `.env.agents` exists.
6. The skill and its scenario.

Steps 1 to 4 need nothing from the operator. Step 5 needs the credential file.

One thing is worth knowing before step 2 and needs a go-ahead: whether the
sign-in activity read works on this tenant at all. It may need a licence as well
as the permission. One read-only call with the existing Entra credentials answers
it. If it does not work, "idle" is dropped from the summary's headline rules and
stays as a rule that is usually "not evaluated".

## Calls made by the designer (the operator can overrule any of them)

1. A new server, not a split across Entra and Defender.
2. Inventory plus last sign-in now; real usage later.
3. Four tools, with `risk` as a closed enum on each list.
4. The severity table, including "owner or sponsor counts".
5. A five-minute in-memory collection shared by the tools.
6. Process-signal rows are included, marked low confidence.
7. Idle means created more than 90 days ago and no sign-in for 90 days.
8. The skill is written in the current format, since the lean format was not
   merged.
9. Owner and device names are in the findings, as in the other servers.
10. The takeover lists are `f0_posture`'s starting lists, as constants.
11. A rule whose input was not read is reported as not evaluated.
12. The `AgentsInfo` merge by `EntraAgentId`, so one agent is one finding.
13. The script keeps its two credential files.

A fresh reviewer read this design as a builder on 2026-12-06 and asked eight
questions. Calls 9 to 13, the list behaviour under Tools, and the idle
definition are the answers.

## Left to the builder

- The exact permission list, from Microsoft's documentation and the live test.
- Bounds on the hunting queries (row caps, the look-back for process events).
- The evidence keys' exact spelling and the wording of each recommended action.
- The neutral tools used as routing controls.
