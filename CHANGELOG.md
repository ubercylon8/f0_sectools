# Changelog

All notable changes to f0_sectools are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **`claude-f0`: f0_sectools on or off per Claude Code session.** A launcher
  (`integrations/claude-code/claude-f0`) starts Claude Code with an in-repo plugin
  loaded for that session only: the nine read-only servers, each in cloud mode
  (`F0_MODEL_BOUNDARY=cloud`), and the 32 skills as links into `skills/`
  (invoked as `/f0-sectools:<name>`). The gated-write server is left out. It also
  loads deny rules for reading `.env*` files anywhere on disk and running
  `scripts/`, the two obvious routes around the egress log (each form probed in a
  headless session), and appends `f0-session-prompt.md`: a
  list stops at 100 rows with no page 2, totals come from the summaries, and the
  model sees further by narrowing the question and asking again. Plain `claude` loads none of it; `/mcp`
  turns single servers off mid-session. Drift-guarded like the other runtimes.
- **Cryptography inventory for post-quantum planning** (two read tools and a skill;
  Defender goes from eight tools to nine, Tenable from seven to eight, the library
  to 69). Both lead with a summary whose counts cover everything read, not the rows
  after it; a count from a cut list reads `at least N`, and one that needs a list
  that was not read or is cut reads `not computed`. Neither returns a verdict or a score.
  - **`get_cryptography_inventory`** (Defender) — `view` picks one of three:
    `certificates` (weak, SHA-1, expired and valid-past-2030 certificates by issuer,
    from the local-machine stores of Windows devices that report to Defender
    Vulnerability Management), `libraries` (OpenSSL copies by version, with the
    folders that hold a 1.x copy) or `platforms` (devices seen in the last seven days
    by the TLS their Windows build's built-in TLS can negotiate). A path under a
    profile root it recognises (`Users`, `Documents and Settings`, `home`) never
    returns the account name. Needs `ThreatHunting.Read.All`; the `certificates` view
    also needs the Defender Vulnerability Management add-on or standalone plan, or
    Defender for Servers Plan 2. The software inventory behind `libraries` is in the
    core plan, and `platforms` reads `DeviceInfo`, which comes with Microsoft Defender
    for Endpoint.
  - **`get_cryptography_exposure`** (Tenable) — fresh hosts per weak-cryptography
    plugin (TLS 1.0 and 1.1 offered, TLS 1.2 and 1.3 offered, short RSA keys, weak
    certificate hashes, weak SSH key exchange), counted from the whole host list of
    each plugin and not from a page. `max_age_days` leaves out hosts not seen
    recently; plugin output text is never returned.
  - **Skill `inventory-cryptography`** — four calls, reported under storage, runtime
    and network (code is not covered), with what the inventory does not see stated
    at the end. A scenario in the agentic eval holds the three counts a model gets
    wrong when it adds up rows.
- **Three Entra tools for identity depth** (the server goes from five tools to eight;
  67 in the library at that point). All three lead with a summary whose counts cover everything
  read. They need the application permission `AuditLog.Read.All` on the Entra app
  registration (a new requirement for this server; the server README lists it per
  tool); without it each returns the standard permission-missing finding.
  - **`list_sign_ins`** — one account's or one address's sign-in history: who signed
    in, from where, to which application, and whether it succeeded. Filters by `user`
    (sign-in name or object id), `ip_address`, `outcome` and `kind` (interactive or
    non-interactive). A sign-in name is resolved to an object id first and the log is
    only ever filtered on that id: the log's own filter on a name is case-sensitive and
    returns nothing for another spelling. Severity is the platform's risk level for the
    sign-in. Reads the beta endpoint, and needs Entra ID P1.
  - **`list_directory_changes`** — who changed what in the directory: role
    assignments, application credentials and consents, user and group changes, policy
    edits. Filters by `category`, `actor` and `target`. A fixed list of sensitive
    operations sorts first across the whole scan and is raised to `medium`: role
    additions and removals, application credentials, consents and owners, policy
    and conditional access changes, domain and federation settings, security-info
    changes made for someone else, password resets and account disabling. Two more
    are raised only in part: an application update that changes redirect URIs, and
    an addition to a group that can hold a directory role. `category="policy"`
    covers conditional access edits and leaves out access-review and terms-of-use
    traffic. A row shows up to three changed properties with their old and new
    values, except where a value could be a credential: on any password operation,
    and for a property whose name redaction would treat as a secret's, the row
    reads "values withheld". A user
    `actor` is matched by the tool over the records it read, and the summary says so:
    the platform accepts a filter on the initiating user and does not apply it. Any
    other `actor` is read as an application's name, and the summary says that too.
    An account the directory no longer holds is still matched over the log. The
    platform's filters on an application's or a target's name match the exact
    spelling, case included; when they keep nothing the tool reads the window again
    without them and matches the name itself, in any case.
  - **`get_mfa_registration`** — how many members and administrators can use MFA,
    which methods are registered, and the accounts that cannot (administrators, or
    with `scope="all"` every member). Every count is the platform's own; guests are
    counted apart and never listed.

  Both log tools read at most the newest 1,000 records of the window (`hours_back`,
  1 to 720); past that every count reads "at least N". A page of either holds at
  most 50 rows. Counts per operation, category and method are numbered evidence
  lines with the name in the value (`sensitive_1` = `Add member to role: 4`), so
  that a name such as "Reset user password" in a key cannot make redaction blank
  the count. A filter the platform refuses (HTTP 400) is a finding. Skills
  `entra/identity-risk-review` and `entra/privileged-access-review` gain steps for
  them, and there are three new answer scenarios.

  Measured on two local models: each of the six facts the scenarios ask for is
  right in 10 runs of 10, and tool routing is no worse than with three neutral
  tools in their places. One collision is open: on one model a question about
  logons on a device goes to `list_sign_ins`. Tables, the live check and known
  limits: `evals/AGENTIC.md`, "Entra identity depth".
- **`GraphClient.get_up_to`** (core) — reads pages until a cap and says whether the
  platform had more, for tools that scan a bounded window. It makes at most 50
  requests and never follows the same next link twice.
- **Opt-in cloud-model boundary (`F0_MODEL_BOUNDARY=cloud`)** — for sessions where
  the operator deliberately runs the tools behind a hosted model. Off by default;
  unset, empty or `local` changes nothing and writes no file. In `cloud` every
  result our tools return, error findings included, is logged to a local egress log
  (`~/.f0sectools/egress/egress.log`, or `$F0_EGRESS_DIR`: time, tool, redacted
  arguments, finding count, byte count and SHA-256 of a canonical form) before it
  is returned, and a result that cannot be logged is withheld;
  `F0_EGRESS_LOG_PAYLOAD=true` also keeps each payload. Every gated write is
  refused on its first call, before any platform call, and `GatedAction` refuses
  too. Each server prints one start-up line on stderr. Any unrecognised value
  counts as `cloud`. The variable is a declaration by the operator, not
  detection, and the mode is not a privacy feature: the data leaves the host on
  purpose. Both guarantees cover the MCP tool surface only; a hosted model with a
  shell can bypass them through `scripts/`. Tool names, schemas and descriptions
  are unchanged. The Claude Code guide and `examples/mcp/claude-code.mcp.json`
  set it; the other runtime guides show how to. See
  [running behind a hosted model](docs/explanation/security-model.md#running-behind-a-hosted-model-opt-in).
- **`get_user_risk` (Entra)** — answers "is this user risky" for ONE user, by sign-in name
  or object id. The leading finding is one of: at risk (then up to ten active detections;
  `active_detections` reads `10+` when more exist, `not read` when that read failed),
  no active risk, no such user, "no risk record; could not confirm the user exists" (the
  directory read was refused or failed), or "Cannot look up" (an account name such as
  `jdoe` or `CORP\jdoe`, which makes no Graph call). When the name filter finds no risk
  record but the user exists, the record is read again by object id before the tool says
  "No active risk". Replaces scanning the newest 25 of `list_risky_users`, which missed
  users beyond the first page. Needs Entra ID P2 and `IdentityRiskyUser.Read.All` for the
  risk read, `IdentityRiskEvent.Read.All` for detections, and a directory read
  (`Directory.Read.All`, already required, or `User.Read.All`) for the existence check;
  without the last two it says what it could not read.
- **`f0-agents-mcp`, a tenth server (live-validated)** — a read-only
  inventory of the AI agents a tenant shows: `get_agent_summary` (counts and the
  risk rules that fire), `list_endpoint_agents` (AI tools found on devices),
  `list_cloud_agents` (agent identities and agent-tagged service principals) and
  `get_agent` (one agent with its complete reach). One snapshot is collected
  through Microsoft Graph, shared by the four tools and kept for five minutes.
  It reads `.env.agents` only. The library now has 64 tools.
- **Skill `review-agent-inventory`** (31 skills now) — reviews the agent
  inventory: counts from `get_agent_summary` first, then the members of each
  high rule, saying "not evaluated", "at least N" and "owner unknown" as the
  tools do. Comes with a multi-step eval scenario built from the real tools' output.
- **Defender `get_incident`** — one incident with the alerts that belong to it,
  plus the hosts and accounts those alerts name (read-only, at most 25 alerts,
  with a note when the incident has more). Until now no tool said which alerts
  belong to which incident: `list_alerts` is tenant-wide and carries no incident
  id, so a model asked to triage an incident had to guess. Defender now has
  eight tools.
- **Answer eval** (`evals/agentic_scorecard.py`, `evals/grounding.py`) — the
  multi-step skill eval now also reads the model's written answer. It reports
  whether the answer names the right alerts and hosts for an incident
  (right / declined / wrong) and whether it contains a name, id, date, time or
  number that no tool returned. Runs can be labelled as arms, read skill text
  from a git ref, and be re-scored from the stored answers. What the check can
  and cannot see is listed in `evals/README.md`.
- **Routing controls** (`evals/routing_controls.py`) — per-task routing passes
  with a tool removed or a neutral placebo tool added, to tell what a new tool
  costs the others from what any change to a 59-tool list costs.
- **Summary findings, and a mark that tells them from rows**
  (`core/f0_sectools_core/paging`). `summary_finding` builds a finding that
  leads a list with totals taken from the whole result; `is_row` says whether a
  finding is a real row. Every "Showing M of N" note now carries the evidence
  pair `part: note` (plus `shown`, and `total` when the platform gave one), and
  a summary carries `part: summary`; the mark is only the first evidence pair.
  In a persona report, notes and summaries are not rows and are not counted. A
  group whose list was cut reads `10+` on its count tile, or `10/40` when the
  platform's total is known and larger than the rows shown. A group filtered
  to the report window counts only the window. No tool returns
  a summary yet; the Entra tools are first.
- **Typed fact lines in the answer eval** — a scenario can declare `facts:`
  (a number, a choice, or a set) that the model must state on a fixed line, each
  scored right / declined / wrong. A scenario is checked when it loads: an
  unquoted YAML `yes` or `no` is rejected instead of being read as a boolean.
  Scenarios that only use `attribution:` are sent and scored exactly as before.

### Changed
- **Defender: incident counts by severity, and an incident's techniques and exact keys**
  (no new tool; argument schemas unchanged).
  - **`list_incidents`** now leads with a summary from Defender's own counts: open
    incidents in total and by severity (`incidents_total`, `incidents_high`,
    `incidents_medium`, `incidents_low`, `incidents_informational`,
    `incidents_other_severity`), whatever `severity_min` and `limit` the rows were
    asked with (`state="all"` counts closed ones too). A count that cannot be read
    reads `not read` with the HTTP status or `timeout`, never zero, and the rows still
    return; severity counts that add up to more than the total (Graph ignored a filter)
    all read `not read`. The counts wait at most 20 seconds. Defender has no critical severity; the summary says that a row marked
    critical (a high-severity incident with more than three alerts) is counted under
    high. The call makes five more small requests than before; the Defender incidents
    API documents 50 calls a minute.
  - **`get_incident`**'s incident finding adds `techniques` (the MITRE ids of every
    alert, including alerts beyond the 25 shown, also as `mitre` references),
    `host_ids` (each host with its Defender device id, the id `isolate_host` takes) and
    `account_ids` (each account with its Entra object id, which `get_user_risk`
    accepts). A host with no DNS name is now named by its host name instead of being
    left out, and an account with no sign-in name is marked `(not a sign-in name)`.
  - `scripts/live_smoke_defender.py --incident-shape` prints the kind of value in each
    summary field and yes/no answers, with no title, name, id or figure from the tenant.
- **Intune: the compliance summary counts unencrypted and stale devices, and the stale
  list is worst first** (no new tool; argument schemas unchanged).
  - **`get_compliance_summary`** now also reads the device list (up to 10,000 devices)
    and adds `devices_stale` (not synced in 30 days), `devices_unencrypted` with the
    largest operating systems, `devices_encryption_not_reported`, each pair of gaps,
    `all_three_gaps` and `devices_with_two_or_more_gaps`. A cut list reads `at least N`;
    a list that could not be read reads `not read` (with the HTTP status or `timeout`),
    and the six compliance counts still return. `device_list_matches_compliance_counts`
    says `no` when a whole list disagrees with the platform's own counts. The title gains
    the unencrypted and stale counts. The call makes up to ten more requests than before.
  - **Linux devices are never counted as unencrypted.** Intune reports "not encrypted"
    for every Linux device, so they are counted under
    `devices_encryption_not_reported`, and a Linux device row reads
    `encrypted: not reported` where it read `encrypted: False`.
  - **Every device row carries a `gaps` line** (`unencrypted`, `stale`,
    `noncompliant`, or `none`), from `list_managed_devices`, `get_managed_device` and
    `list_stale_devices`.
  - **`list_stale_devices`** reads every stale device, returns the worst first (more
    gaps, then company-owned, then longest since last sync) and its note states how many
    stale devices there are. It returned the platform's first page in no order, with a
    note that had no total. `days` is now bounded to 1 to 3650 (zero or less called every
    device stale).
  - `scripts/live_smoke_intune.py --shape` prints the kind of value in each summary
    field and yes/no answers, with no title, name or figure from the tenant.
  - Measured on two local models and shape-checked on a live tenant; see the wave 2
    section of `evals/AGENTIC.md`.
- **`list_conditional_access_policies` returns one page** — it takes `limit` (default
  25, maximum 100) and adds a "showing M of N" note when there are more policies. The
  summary still counts every policy. A caller that read every policy from this tool
  must now pass `limit`, and a tenant with more than 100 policies sees the first 100.
  Disabled policies are listed first, then report-only, so a cut page keeps the
  ones the summary flags.
  The posture report takes its policy total from the summary, so its "of N" is
  unchanged.
- Docs: the user guide, the architecture pages and the setup pages now cover
  `f0-agents-mcp` (workflow, FAQ and troubleshooting entries, diagrams, `.env`
  lists).
- **`f0-agents-mcp` reads owners and sponsors in batches** — one Graph JSON batch
  carries 20 of the per-agent reads, so the owner and sponsor reads cost about a
  tenth as many Graph calls as agents, where they cost two calls per agent.
  `GraphClient.batch_get` in core does the batching: results in request
  order, an item answered 429 is sent again after the longest `Retry-After`, and a
  failed item costs only that agent's answer. A batch call that fails costs only
  its own 20 agents' answers (owner unknown), and when every call fails the read
  is reported as not read. Checked read-only against a live tenant: every read
  succeeded, and the collection made about a tenth of the Graph calls it made before.
- **The prompt and persona texts know the agent inventory** — the portable system
  prompt lists it among the servers and gains one routing line (what is present and
  configured, not what an agent did); the pi, opencode and Hermes identity texts name
  it. The Hermes identity text also names Purview and Sentinel, which it lacked.
- **`get_agent_summary` says which count is part of which** — `Unowned agent: 12,
  5 of them with reach` and `Self-approving agent: 4, 1 of them on a server`. The
  parent finding carries the subset number as evidence (`with_reach`, `on_server`)
  and the subset finding names its parent (`subset_of`). Before, both lines pointed
  at the same list call and a reader could not tell whether to add them.
- **Three skills read the answer from the Entra tools** — `triage-incident-cross-platform`
  asks `get_user_risk` about the incident's account and reports its answers as
  different things ("not currently flagged" only for "No active risk"); `review-privileged-access`
  takes its counts from the leading summary (`holders_global_administrator`,
  `multi_role_principals`, `assignments_total`), says "active", and says when eligible
  assignments were not read; `audit-conditional-access` reads each policy's own fields and
  the summary's counts instead of judging a policy by its name. Three "after" eval scenarios
  (`cross-platform-user-risk`, `entra-privileged-access`, `entra-conditional-access`) ask the
  same questions of the same payload as their "before" files, with mocks generated from the
  new tools. Measured on two local models, ten runs a cell: the five facts (is the
  incident's user risky, the Global Administrator count, principals with several critical
  roles, enabled policies requiring MFA for all users, whether legacy authentication is
  blocked) went from 1 right in 100 answers to 98 in 100 (the two misses declined; none
  wrong), and tool routing is no worse than with a neutral tool in `get_user_risk`'s
  place. Tables, cautions and known limits: `evals/AGENTIC.md`, "Phase 3 wave 1".
- **Entra `list_conditional_access_policies` says what each policy does** — every row now
  carries its grant controls (terms of use and custom factors are named, and are not MFA),
  whether the grant requires MFA (a policy that accepts MFA *or* a compliant device does
  not), whether it covers all users, how many users, groups and roles are excluded,
  `all_apps` (all applications, not one application or a user action) and `conditions` (what
  narrows it: sign-in risk, user risk, insider risk, locations, platforms, devices, auth
  flows), its client app types, and whether it blocks legacy authentication. A leading
  summary counts policies by state and the enabled ones that require MFA for all users on all
  applications with no extra condition (exclusions are not weighed) and that block legacy
  authentication. Two local models read the policy names
  instead ("Require MFA for all users" is report-only; "Block legacy auth" does not block)
  and answered wrong 39 of 40 times. The security-engineer report's conditional-access tile
  now reads `10/15` when it cuts the list.
- **Entra `list_privileged_role_assignments` leads with a summary of every
  assignment** — total active assignments, distinct holders of each critical role
  (`holders_global_administrator`, ...), principals holding two or more critical
  roles, group holders (a group counts once, members are not counted) and the
  eligible (PIM) assignment count (all roles), which the already-required
  `RoleManagement.Read.Directory` covers when the tenant has PIM (Entra ID P2 or
  Governance) and says `not read` when the read is refused. `holders_global_administrator`
  is always present, 0 included. Two
  local models asked "how many Global Administrators?" counted the page and were
  wrong 20 of 20 times. The "more available" note now carries the real total, and
  a group's row title ends `(group)`.
- **The two incident-triage skills take an incident's alerts from
  `get_incident`** instead of the tenant-wide `list_alerts`
  (`triage-defender-incident`, `triage-incident-cross-platform`). Measured on
  two local reasoning models: alerts and hosts right in 40 of 40 runs, against
  0 of 40 before (`evals/AGENTIC.md`).
- **The answer eval samples.** It no longer sends `temperature: 0` by default
  (`--temperature server`); at 0 every repeat of a cell was the same answer.
  The routing eval is unchanged.
- The July scorecard for the multi-step eval moved to `evals/AGENTIC-2026-07.md`.
- **Two skills asked for an incident's hosts from a tool that does not return
  them.** `triage-defender-incident` asked for "the entity it concerns" one step
  before `get_incident`; `intune-device-triage` took a device name from
  `list_incidents` / `list_alerts`, which carry none. Both now read the `hosts`
  evidence of `get_incident`.

### Fixed
- **`list_vulnerability_assets` returned only the first character of a host's address
  and domain name** when the platform sent them as text and not as a list. It now
  returns the whole text.
- **`get_user_risk` keeps its answer when its re-check fails** — when the read by
  sign-in name found no risk record and the follow-up read by object id failed, the
  tool reported a missing permission that had just worked, or raised. It now says no
  record was found by sign-in name and that the re-check was not permitted or failed.
- **Entra conditional access: `"none"` is not a condition** — a policy whose
  authentication-flow transfer method is the string `none` no longer counts as
  carrying an extra condition, so it is no longer left out of the "requires MFA for
  all users" count for that reason.
- **`f0-agents-mcp`: an owner or sponsor the app may not read in full still counts**
  — Graph returns such an object (for example a group, without a group-read
  permission) with its id and null names. It was dropped, so an agent whose only
  sponsor was a group read as unowned. It now reads as `group (name not readable)`.
- **`f0-agents-mcp`: `Qwen Code` is a coding agent**, not kind `other`.
- **`f0-agents-mcp`: a local agent with no device name stays an endpoint agent.**
  A row of Defender's agent table counted as an endpoint agent only when it carried
  a device name; without one it was listed as a cloud agent "known to Defender only"
  and judged by the cloud rules. A row whose `Platform` is `LocalAgents` is now an
  endpoint agent either way, with `device=unknown`. Cloud rows are unchanged.
  Checked with seeded rows only, not yet against a live tenant.
- **ProjectAchilles `get_weak_techniques` dropped the worst technique.** A
  score of exactly 0 was sorted as 100, so the least-covered technique left the
  "lowest-scoring" list. A technique with no score at all is now shown as
  "No score" instead of 0%, and an unreadable score (empty or not a number) no
  longer fails the tool.
- **Tenable `get_asset_vulnerabilities` could answer for the wrong host.** A
  host name or IP address was matched by substring and the first hit won, so
  `web-01` could return `web-010`'s vulnerabilities and `10.0.0.1` matched
  `10.0.0.12`. It now matches the whole name, address or id first, then the
  short name, then a substring only when exactly one asset contains it. When
  several assets fit it returns one finding listing up to five candidates and
  asks for an exact one. Findings name the asset that was matched, not the text
  that was asked for.
- **Intune `get_managed_device` broke on a device name containing a quote.**
  The name went into a Graph filter unescaped. Quoting is now done by one
  helper in `core` (`odata_quote`).
- **Defender `list_alerts` failed on every call with HTTP 500.** Microsoft Graph
  now answers 500 to `$select=mitreTechniques` on `/security/alerts_v2`, alone or
  beside any other field (found on a live tenant, 2026-12-06). The tool no
  longer sends `$select` for alerts, so each alert comes back whole and the
  findings keep their MITRE references. `list_incidents` and `get_incident` were
  not affected: the same field inside an incident's `$expand` works.

## [0.3.0] — 2026-08-12

### Added
- **`sentinel-mcp` — ninth server** (Microsoft Sentinel, SIEM pillar).
  Read-only: KQL telemetry over the Log Analytics workspace (guided
  `hunt_firewall` and `hunt_dns_web` plus a custom `run_kql` escape hatch),
  fast M365 audit search (`search_office_activity`, seconds instead of
  Purview's 5-15 minute asynchronous search), the Sentinel SOC incident queue
  (`list_sentinel_incidents`, with MITRE tactics, status and owner), analytics-
  rule detection coverage (`get_detection_coverage`), and `list_data_sources`
  to discover what a given workspace actually ingests before hunting it.
  Two-way routing docstrings point operators at the right server: Sentinel vs.
  Defender for incidents and for KQL (different table universes), Sentinel vs.
  Purview for M365 audit.
- **Umbrella cloud firewall reachable as `hunt_firewall(surface="cloud")`.**
  `Cisco_Umbrella_firewall_CL` is not a duplicate of the CEF perimeter table:
  those are on-prem appliances seeing traffic that crosses the office network,
  this is the cloud-delivered firewall seeing roaming clients that never touch
  it. On the validation workspace the perimeter carried a named user on 0.14%
  of 108M rows/7d and the cloud firewall on 100% of 10.6M — ten times smaller
  and fully attributed, so it answers "which user opened this connection",
  which the perimeter cannot. Aggregates by identity when called bare.
- **Umbrella identities are searchable and readable.** `hunt_dns_web`'s
  `indicator` now matches the identity and address columns, not just the
  domain, and every row carries `identity_host` (the machine) and
  `identity_user` (the AD user) as separate fields. Previously the identity was
  returned as a JSON array inside one evidence value, so "who resolved this"
  needed a parse the caller was unlikely to make and "which machine" looked
  unanswerable. `validate_indicator` accepts a UPN accordingly — one extra
  character (`@`), still no quote, backslash or whitespace.
- **Local eval dashboard** (`evals/`) — a live view over the scorecard while a
  run is in progress: per-server and per-model matrix, per-cell drill-down to
  the failing task, elapsed time and a column-weighted ETA, and a roster-aware
  trend across runs. Local-only, no external assets.
- **Detection-coverage pillar in the generated CISO report**, so the report
  matches the risk-rollup skill it is meant to mirror; the per-rule inventory
  goes to the detection-engineer persona, where the detail belongs.

### Changed
- **Hunt-result columns whose names hint at a secret are now redacted too.**
  `redact_finding`'s evidence-key pass (see Fixed, below) applies to *every*
  evidence key, including the raw column names a hunt tool like Sentinel's
  `run_kql` copies straight from the query result — an operator didn't
  previously need to think about a KQL column name colliding with the
  secret-hint list. Confirmed columns now blanked: `TokenIssuerType`,
  `IncomingTokenType`, `CookieCount`, `ApiKeyId`, `PasswordExpiry`,
  `CredentialsUsed`. `AuthenticationDetails` and ordinary columns are
  unaffected — the hint match is a substring check against a short, specific
  list (`token`, `cookie`, `apikey`, `password`, `credentials`, …), not
  anything containing "auth". `TokenIssuerType` is a genuinely useful sign-in
  triage column; expect it (and any column with a secret-shaped name) to come
  back as `«redacted»` rather than its real value.
- **Migrated to the MCP Python SDK 2.0** across all servers (`FastMCP` →
  `MCPServer`).
- **Credential files are located by search, not by the working directory.**
  Every server used a bare relative `load_dotenv(".env.<platform>")`, which
  resolves against whatever directory the MCP client happened to start in — so
  launching a runtime from a subdirectory of the checkout started all nine
  servers with no credentials and an error that pointed at the credentials
  rather than at the launch context. `core/auth/env.py` now searches
  `$F0_SECTOOLS_ENV_DIR`, then the working directory and its parents, then the
  installed package's checkout. **Only `<PLATFORM>_*` variables are injected**:
  Critical Rule 7 is per-platform isolation, and a file loaded wholesale could
  also set process-wide values such as `HTTPS_PROXY`, which httpx honours on
  calls carrying a live token. Anything else in a `.env.<platform>` file is now
  ignored — export it in the environment instead.
- **The Sentinel incident queue returns open work by default.**
  `list_sentinel_incidents` defaulted to `status="any"`, so the tool described
  as "the SOC incident queue" returned closed incidents as current work — on
  the validation tenant, 23 Closed against 2 New when exactly 2 were open. The
  default is now `status="open"`, expressed as an exclusion (`!~ "Closed"`) so
  a status Sentinel adds later counts as open work rather than disappearing.
  `status="any"` restores the previous behaviour.
- **`hunt_firewall` takes `surface` as its first argument.** MCP clients pass
  arguments by name and are unaffected; anything calling
  `f0_sentinel_mcp.tools.hunt_firewall` positionally must be updated.

### Fixed
- **`run_kql`'s control-command guard classifies every line at face value**,
  with no verbatim-string exemption. The guard already rejected a dot-command
  on any line, not just the first, but an exemption added to stop that check
  from misreading the interior of a multi-line Kusto verbatim string
  (`` ``` ``...`` ``` ``) was computed from the caller's own query and
  activated over caller-controlled lines — so a control command hidden behind
  a fence that only *looks* like a verbatim string to this guard (inside a
  `//` comment, inside a quoted string literal) reached the client
  unrejected. The exemption is removed outright, not repaired: a partial
  lexer can only ever subtract text from the check, never make it stricter.
  The classifier is also tightened to treat a dot followed by whitespace or
  an invisible character before a letter (`. drop`, `.\tdrop`, a zero-width
  space) as a control command too, matching how Kusto's own parser tolerates
  them. The accepted trade-off: a legal KQL query embedding a multi-line
  verbatim string whose interior line opens with a dot-letter sequence is now
  rejected as a false positive — see the comment above
  `_line_control_command_reason` in
  `servers/sentinel-mcp/f0_sentinel_mcp/tools.py`.
- **Every server's `_render` now redacts through `redact_finding`**, not the
  weaker `redact_obj`. `redact_obj` only ever sees the literal `key`/`value`
  keys of a flat evidence entry; `redact_finding`'s extra evidence-key pass
  blanks a value sitting under a secret-hinting key name (e.g.
  `client_secret`), which previously only the generated-report path did.
- **No exception leaves a tool unredacted or without a finding.** Servers
  mapped the errors they expected; everything else — a transport failure, an
  unmapped status, a bug in the mapping code — propagated past `_render` and
  reached the client as a raw exception string, breaking Critical Rule 3
  (redaction covers error paths) and Rule 4 (every tool returns the findings
  schema) on all nine servers and all 58 tools. `core/redaction/boundary.py`'s
  `guarded_tool` now wraps every registered tool, turning an unclaimed
  exception into one redacted posture finding whose message is truncated to
  300 characters. Cancellation still propagates.
- **A gated write that executed but failed to audit no longer reports as a
  failure.** The platform call necessarily runs before the audit record can
  describe it; if that record throws, the guard above would have rendered
  "temporarily unavailable" — the opposite of what happened. It is now a
  high-severity `action` finding stating the action took effect and must not be
  retried, which matters because chat-confirm tokens are deliberately not
  single-use.
- **Every Sentinel tool now discloses truncation, and none over-reports it.**
  Three of seven cut results silently (25 of 55 deduped incidents dropped with
  no note); the four that did disclose inferred it from `len(rows) >= limit`,
  which cannot tell an exactly-full page from a truncated one. Every
  row-returning query — including the aggregate paths — fetches one spare row
  and reports what it observed.
- **`hunt_dns_web` on the dns surface can be searched by IP.** Its help text
  advertised "a domain, URL fragment, or IP", but only `Domain_s` was matched,
  so an IP indicator validated and then matched nothing — answering "no
  activity" to a question that was never asked.
- **Intune stale-device fixtures are relative**, so the test stops rotting as
  wall-clock time passes.
- **ProjectAchilles no longer drops `interval` in silence** on the snapshot
  path.
- **Defender tool descriptions lead with what the tool does**, not how it
  builds its KQL — a routing fix for small models, not cosmetics.
- Numerous eval-harness fixes: a 60s timeout reported itself as an unexplained
  endpoint error; a completed cell was hidden after a narrowed re-run; a suite
  the model never saw could be scored.

### Security
- **Every GitHub Action is pinned to a commit SHA**, and TruffleHog,
  dependency-review and zizmor were added to CI.
- **Dependency overrides clear the `cryptography` and Pygments advisories**
  that LimaCharlie's pins held back, capped below their next major.

## [0.2.1] — 2026-07-25

Twenty-seven merged PRs since 0.2.0. Two themes: **persona posture reports** as a
shareable deliverable, and a **read-tool audit** that found several tools were
presenting already-handled records as current.

**Read the Changed section before upgrading** — several tools now return
materially different results by default. That is the point of the release, but it
will change what your agents report.

### Added

- **Persona posture reports** — `scripts/gen_report.py` + the
  `generate-report` skill turn gathered findings into a shareable deliverable:
  **Markdown and a standalone, self-contained HTML page always**, plus an optional
  **PDF** (`--pdf`, needs the `[reports]` extra), in **English or Spanish**.
  Four personas, each with its own title and its own gathered data — Executive
  Risk Briefing (CISO), Detection Coverage Report, Threat Hunting Report,
  Security Hardening Report. Every report opens with a "Posture at a glance"
  tile grid, ends with **open questions for the operator**, and states coverage
  explicitly: a dark platform degrades to "not assessed" and the report still
  generates.

  The narrative (executive summary, risk framing, open questions) is authored by
  the agent; **every number is re-gathered by the engine itself**, fresh and
  redacted, so no figure is ever transcribed by a model. The deterministic
  engine lives in `core/f0_sectools_core/reports/` and is platform-free and
  model-free; all platform wiring is in `scripts/report_gather.py`.
- **`purview-mcp` — eighth server** (Microsoft Purview, data-risk pillar).
  Read-only: DLP alert rollup + list, insider-risk alerts (both via the GA
  `security/alerts_v2` Graph endpoint), sensitivity-label inventory (Graph
  beta), and a guided **async two-phase** unified-audit search
  (`search_audit_log` polls briefly, hands back an `audit_query_id` for
  `get_audit_results` when the tenant's query runs long). Explicit non-goal:
  the Compliance Manager score (no public API).
- **opencode runtime** — [opencode](https://opencode.ai) (≥1.18) is wired as an
  in-repo project config: run `opencode` from the checkout and the MCP servers,
  all skills (via opencode's **native** SKILL.md loader — committed symlinks, no
  forks), and the four role personas auto-load. The gated-write server ships
  `enabled: false`.
- **Hermes profile distribution** (`integrations/hermes/distribution/`) — a
  git-installable Hermes Agent profile: `hermes profile install
  ./integrations/hermes/distribution` stands up the security agent from a
  checkout, with servers and skills resolved at runtime from
  `${F0_SECTOOLS_DIR}` and secrets kept in the per-platform `.env` files.
- **CISO risk-rollup skill** (`skills/cross-platform/ciso-risk-rollup`) — one
  executive playbook pulling a headline posture number from each of the six
  platforms, ranking top risks by actual severity, and reporting a partial
  rollup gracefully when a platform is dark.
- **LimaCharlie tag view & user-focused queries** — `list_sensors` gains a `tag`
  filter, and `query_telemetry` gains a `user_activity` hunt preset plus a
  `username` filter, boundary-anchored (`DOMAIN\user`-aware) so lookalike names
  never match.
- **LimaCharlie sleeper visibility** — sensor tags are surfaced: `get_sensor`
  lists them (flagging dormant `lc:sleeper` sensors, which collect no telemetry
  by design), a zero-event `query_telemetry` result diagnoses the host's state
  (dormant / offline / online-but-quiet), and `get_org_overview` reports a
  dormant-sleeper census.
- **Truncation disclosure** — `core/paging.truncation_finding`, now used across
  Intune, Tenable, LimaCharlie, ProjectAchilles and Purview so a bounded page
  says how much it withheld instead of reading as the whole set.
- **Documentation overhaul** — new `docs/explanation/` layer
  ([architecture](docs/explanation/architecture.md),
  [security model](docs/explanation/security-model.md),
  [findings schema](docs/explanation/findings-schema.md),
  [small-model design](docs/explanation/small-model-design.md), design-history
  index), a **generated reference with a CI drift guard**
  (`scripts/gen_docs.py` harvests the live FastMCP registries; a test fails CI
  when the output is stale), per-server sample findings validated in CI,
  annotated transcripts including the full gated-write lifecycle, a
  [gated-actions how-to](docs/user-guide/gated-actions.md),
  [FAQ](docs/user-guide/faq.md), [glossary](docs/reference/glossary.md) and a
  [docs hub](docs/README.md). The add-a-platform recipe moved to
  [CONTRIBUTING.md](CONTRIBUTING.md).

### Changed

These change what tools return by default. Each keeps the previous behaviour
available behind an explicit argument.

- **Defender `list_incidents` / `list_alerts` return only unresolved items**,
  newest first, filtered server-side. Previously an arbitrary page was fetched
  and then filtered in Python, so a severity floor could not reach rows the page
  bound had already excluded. Pass `state="all"` for history.
- **Entra `list_risky_users` / `list_risk_detections` return only users and
  detections still at risk**, newest first. Entra retains dismissed and
  remediated entries indefinitely. Pass `state="all"` for risk history.
- **Purview `get_dlp_summary` / `list_dlp_alerts` /
  `list_insider_risk_alerts` return only unresolved alerts.** The DLP headline
  counts open alerts rather than every alert in the window. Pass `state="all"`
  to include resolved ones.
- **Defender `severity_min` now behaves as documented.** `info` and `critical`
  were absent from the lookup table and both silently resolved to `medium`, so
  `critical` returned medium and high items and `info` dropped the low and info
  ones it asked for. Enum arguments also fold case, and an unrecognized value is
  reported rather than reinterpreted.
- **LimaCharlie `get_org_overview` scores fleet dormancy** instead of always
  reporting `info`, and its headline reports the share of the fleet with
  telemetry enabled rather than the online count, which overstates coverage when
  most sensors are dormant. Scored on dormancy alone — offline is transient.
- **Report tiles: an `info` pillar renders `clear` (muted), not `strong`
  (green).** `low` means assessed and judged fine; `info` carries no risk
  judgment, and painting it green asserted good news the data never established.

### Fixed

- **Defender incidents never expanded their correlated alerts** —
  `/security/incidents` omits the `alerts` collection unless `$expand` is
  requested, so the count was always 0 and the "high severity + several
  correlated alerts → critical" escalation could never fire.
- **Silent truncation across twelve tools** (Intune, Tenable, LimaCharlie,
  ProjectAchilles, Purview) — a bounded page read as the complete set.
- **Tenable `list_scans` returned scans in arbitrary order** despite
  `last_modification_date` being available; now newest first, with undated scans
  sorted last rather than dropped.
- **LimaCharlie hostname scoping selected zero sensors** — `query_telemetry`
  exact-matched the caller's hostname while sensors register FQDNs, so a short
  name silently returned 0 events on a host with ~1,000 real events in the
  window. Hostnames now resolve at a dot boundary; an unmatched or ambiguous
  name returns an explicit finding instead of a silent empty result.
- **Purview audit-search resubmit storm** — identical searches within a TTL
  reuse the in-flight query, and `get_audit_results` block-polls like
  `search_audit_log` so a model stops hammering it every few seconds. Tenant
  audit queries genuinely take 5–15 minutes; the guidance now says so.
- **ProjectAchilles fleet-by-tag routing** — sharpened `run_test` /
  `schedule_test` descriptions so a small model runs a whole tag by passing
  `tag=…` instead of enumerating hosts first.
- **Entra `list_privileged_role_assignments` output bounding** — one bounded
  page plus a "more available" note instead of ~100 findings that overflowed a
  small model's runtime output cap; critical roles still first.
- **Report generation**: the parsed `## Risk Framing` narrative was never
  rendered; finding rows lost evidence and MITRE references; metric tiles
  rendered whole titles at headline size; operational personas received the
  CISO's pillar data in an operational layout; a group that ran clean and
  returned nothing reported as "Not assessed"; Spanish reports rendered tile and
  coverage chrome in English.
- **Doc drift**: README server/tool/skill counts, a broken user-guide platform
  table row, `servers/README.md` listing built servers as "planned", a missing
  Tenable tool, and a CLAUDE.md schema example that had drifted from the code.
  The report how-to never explained the required `--narrative` file, and the
  README described reports as "Markdown + PDF" after HTML became a first-class
  always-written output.

### Security

- **Reports pass through the redaction layer.** `core/redaction.redact_finding`
  adds evidence-**key**-aware blanking: `redact_obj` alone cannot see a secret
  sitting under a secret-hinting evidence key, because evidence is a flat
  `{key, value}` list. Applied at both the gather and emit boundaries, and the
  headline split now happens after redaction so a secret spanning the boundary
  cannot escape.
- **opencode gated-write path** — the project config pre-arms opencode's `"ask"`
  permission on the four ProjectAchilles write tools: when an operator opts in,
  every write call requires an interactive TUI approval the model cannot forge,
  layered on the core gate; non-interactive runs auto-reject writes. The server
  still ships `enabled: false`.
- **Hermes distribution** ships the gated-write `f0-pa-actions` server
  `enabled: false` (explicit opt-in), and documents that under Hermes v0.18.2
  the model retains shell access — so the gated-write confirmation is **not
  forge-resistant**; keep `PROJECTACHILLES_ALLOW_WRITE=false` unless that risk
  is accepted.
- **gitleaks allowlist scoping** — the allowlist is scoped to the
  `generic-api-key` rule so it cannot blind whole paths to every other rule.

## [0.2.0] — 2026-07-20

Adds the **ProjectAchilles actions server** (the platform's first full gated-write
integration beyond Defender), a low-friction gated-write confirmation layer,
**fleet-wide** validation runs, and a **small-model-safety** hardening pass —
growing the platform to **45 registered tools across seven live-validated servers**.

### Added

- **`projectachilles-actions-mcp` — seventh server (gated writes).** Runs the
  write side of the validation loop: gated `run_test`, `schedule_test`,
  `set_schedule_status`, `cancel_tasks`, plus reads `list_schedules`,
  `get_task_status`, `list_tasks`. Second consumer of `core/gating` after Defender.
- **Fleet-wide validation runs by tag.** `run_test`/`schedule_test` target a single
  host **or a whole tag/fleet** (every agent carrying the tag, fanned out in one
  gated action); the confirmation is bound to the matched host **count** (a >200-host
  tag is refused, and a changed count auto-refuses a stale confirmation).
- **Fleet status & cancel.** `list_tasks` sweeps a run's per-host task states in one
  call; `cancel_tasks` cancels one task or bulk-cancels by `status`/`search`
  (count-bound); `list_test_executions` gained `test`/`tag`/`hostname` scoping so
  results scope to one run instead of a tenant-wide time window.
- **ProjectAchilles test catalog.** `find_tests` (search by technique/actor/tactic/
  category/tag/keyword) and `get_test` (full detail for one test).
- **Bundle-aware results.** `get_task_status` and `list_test_executions` roll a
  multi-control bundle run up into one COMPLIANT / NON-COMPLIANT finding per host.
- **Low-friction gated-write confirmation.** An approval **watcher**
  (`confirm_action.py --watch` — one keypress, no token through model context) and
  an opt-in **chat-confirm** mode, alongside the existing single-use token.
- **Tenable `list_vulnerability_assets`** — the hosts affected by a given
  plugin/vulnerability (plugin→hosts).
- **Defender `hunt`** — guided advanced-hunting tool (category + indicator →
  server-built KQL) so small models stop guessing field names; `run_hunting_query`
  remains for custom KQL.
- **Claude Code GitHub App** — automated per-PR security review + `@claude` responder.

### Changed

- **Small-model-safe schemas.** Closed-enum params (`severity_min`, `hunt` category,
  `find_tests` `by`, `list_managed_devices` compliance, …) now advertise a `Literal`
  enum in the MCP schema so a small model picks from it; read-tool `limit`s are
  clamped to ≤100 across all servers; read-search inputs are length/control-char
  bounded. Measured on the eval scorecard (e.g. `find_tests` argument-fill 0% → 100%
  on Qwen3.5-9B).
- **Sharper tool-routing descriptions** for the ProjectAchilles catalog-vs-results
  tools (took the projectachilles eval 92% → 100% on Qwen3.5-9B).
- **Shared input validators** (scope/search predicates) hoisted into
  `core/smallmodel` so validation lives in `core` once (Critical Rule 6).
- **Bounded output** — Defender `list_incidents`/`list_alerts` and Entra
  `list_risky_users`/`list_risk_detections` return a single bounded page with a
  "more available" note instead of paginating the whole tenant.

### Fixed

- **ProjectAchilles cyber-hygiene mislabeling** — read the enriched executions
  endpoint so control checks render "passed / not passed", not "NOT blocked".
- **LimaCharlie** — `get_sensor` shape, telemetry sub-hour windows + nested
  projections, result-stream metadata junk inflating counts, and boundary-anchored
  (not substring) domain matching.
- **ProjectAchilles `org_id`** on the actions server; **pi** runtime lifecycle +
  tool-name prefixes; assorted tool-output clarity fixes.

### Security

- Every gated write (Defender host isolate/release; the ProjectAchilles actions
  server) routes through `core/gating` — config flag **and** per-action human
  confirmation **and** a local audit trail. Fleet and bulk actions are count-bound
  so a changed target auto-refuses a stale confirmation, and a mid-batch failure is
  still audited.

## [0.1.0] — 2026-07-14

Initial public release.

### Added

- **Shared `core/`** — findings schema, redaction (applied to all output incl.
  error paths), per-platform `.env` auth, pagination, gated-write machinery +
  audit trail, and persona renderers.
- **Six live-validated MCP servers** — 34 registered tools (32 read + Defender's
  2 gated writes): `defender`, `entra`, `limacharlie`, `projectachilles`,
  `intune`, `tenable`.
- **20 portable [agentskills.io](https://agentskills.io) skills** across the six
  platforms plus cross-platform correlation playbooks.
- **Four role personas** (CISO, threat hunter, detection engineer, security
  engineer) and a **Hermes** integration.
- **Small-model tool-calling eval harness + scorecard** — measures tool-selection
  and argument-filling accuracy per server and across the combined 34-tool
  registry.
- **CI** — tests, ruff, mypy (strict, scoped to shipped source), secret scan
  (gitleaks), and Semgrep as hard gates.
- User guide, runtime-performance guide, and architecture doc.

### Security

- Read-only by default; state-changing actions gated behind a config flag **and**
  a single-use human confirmation token, and audited.
- Credentials never logged, never returned to the model, never leave the host.

[Unreleased]: https://github.com/ubercylon8/f0_sectools/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/ubercylon8/f0_sectools/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/ubercylon8/f0_sectools/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/ubercylon8/f0_sectools/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ubercylon8/f0_sectools/releases/tag/v0.1.0
