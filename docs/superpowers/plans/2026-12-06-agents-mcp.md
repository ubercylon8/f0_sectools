# Agent-Inventory Server (`agents-mcp`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A read-only MCP server, `f0-agents`, whose four tools tell a model which AI agents the tenant has, who answers for each, what it can reach and which run unchecked.

**Architecture:** The reads and parsing in `scripts/agent_inventory.py` move into a package, `servers/agents-mcp/f0_agents_mcp/`, which the script then imports. A collection produces one immutable `Snapshot` (records, which reads succeeded, notes). Rules and the four tools are pure functions over a snapshot, so they are tested without a fake Graph. The server holds one snapshot in memory for five minutes.

**Tech Stack:** Python 3.11+, `mcp` (MCPServer), `httpx` through `core`'s `GraphClient`, `pytest` + `respx`, `uv` workspace.

**Spec:** `docs/superpowers/specs/2026-12-06-agents-mcp-design.md`

## Global Constraints

- The nine Critical Rules in `CLAUDE.md`. Every tool is read-only, returns `list[Finding]`, and is registered as `@mcp.tool()` with `@guarded_tool("agents")` directly beneath it; output passes `redact_finding(f).model_dump()`.
- `source` on every finding is `"agents"`.
- The server loads `.env.agents` only: `load_platform_env("agents")` and `PlatformConfig.from_env("AGENTS")`. It never loads `.env.defender` or `.env.entra`.
- The script keeps reading `.env.defender` and `.env.entra`, keeps its command line, its 0600 register files and its counts-only standard output.
- The register's existing columns keep their names, order and meaning. New `AgentRecord` fields are appended with defaults.
- An MCP server's command arguments are never stored or returned; only its name. The `Instructions` column of `AgentsInfo` is never read into a record.
- Flat tool arguments; enums as `Literal`; default `limit=25` through `clamp_limit`.
- All fixture data is invented. No tenant, person, device or agent name from the real tenant, and nothing from `reports/`.
- No builder or subagent reads, creates or prints a `.env*` file, and none calls a live platform. Task 9 is the only live step and is run by the controller on the operator's go-ahead.
- After any tool, docstring or skill change: `uv run python scripts/gen_docs.py`, and commit what it writes.
- Gates for every task: `uv run pytest -q`, `uv run ruff check .`, `uv run mypy .`.
- Conventional commits; stage named files only; never push.
- Takeover lists, verbatim. Roles: `Global Administrator`, `Privileged Role Administrator`, `Privileged Authentication Administrator`, `Security Administrator`, `Conditional Access Administrator`, `Hybrid Identity Administrator`, `Application Administrator`, `Cloud Application Administrator`. Graph permissions: `RoleManagement.ReadWrite.Directory`, `AppRoleAssignment.ReadWrite.All`, `Application.ReadWrite.All`, `Domain.ReadWrite.All`.
- Idle: created more than 90 days ago **and** no sign-in in the last 90 days.

## Review Focus

1. **A read that failed must not look like a clean result.** With sign-in activity unread, no agent is idle and no count says "0 idle"; the summary says the rule was not evaluated. (Tests in Tasks 3 and 5.)
2. **An agent in both Defender's table and Entra is one finding.** A row with `EntraAgentId` equal to a collected identity's id must not also appear as an endpoint agent or be counted twice. (Task 2.)
3. **A secret inside a tool server's arguments or URL must not reach a finding.** Feed a record whose raw data has `commandArgs` with a token and an `McpServers` URL with a key in its query string. (Tasks 2 and 5.)
4. **The summary's count for a rule equals what the list returns for that `risk`,** including when the list is cut at `limit`. (Task 5.)
5. **An unknown or malformed `agent_id` returns a finding, not an exception,** and a `proc-` id never contains an account or device name. (Tasks 2 and 5.)

---

### Task 1: Move the script's code into the package

**Files:**
- Create: `servers/agents-mcp/pyproject.toml`, `servers/agents-mcp/f0_agents_mcp/__init__.py`, `servers/agents-mcp/f0_agents_mcp/records.py`, `servers/agents-mcp/f0_agents_mcp/collect.py`
- Create: `servers/agents-mcp/tests/test_records.py`, `servers/agents-mcp/tests/test_collect.py`
- Modify: `scripts/agent_inventory.py`, `scripts/test_agent_inventory.py`

**Interfaces:**
- Produces, in `records.py`, moved unchanged: `AgentRecord`, `classify_product`, `is_agent_tagged`, `parse_defender_agents`, `parse_entra_agents`, `parse_process_signals`, `blueprint_label`, `accountable_party`, and the constants they use.
- Produces, in `collect.py`, moved unchanged: `collect_defender_agents(gc)`, `collect_process_signals(gc, days=7)`, `collect_entra_agents(gc)`, each returning `tuple[list[AgentRecord], str]`.
- The script keeps `summarize`, `write_register`, `gather`, `main`, and re-exports the moved names so `from scripts import agent_inventory as inv; inv.parse_defender_agents` still works.

- [ ] **Step 1:** Create `pyproject.toml` on the pattern of `servers/entra-mcp/pyproject.toml`: name `f0-agents-mcp`, script `f0-agents-mcp = "f0_agents_mcp.server:main"`, package `f0_agents_mcp`. Run `uv sync --all-packages`.
- [ ] **Step 2:** Move the tests that cover parsing and collection from `scripts/test_agent_inventory.py` into the two new test files, importing from `f0_agents_mcp`. Leave in the script's test file the tests of `summarize` and `write_register`, plus one new test:

```python
def test_script_reexports_the_moved_names():
    from f0_agents_mcp import collect, records
    assert inv.parse_defender_agents is records.parse_defender_agents
    assert inv.collect_entra_agents is collect.collect_entra_agents
    assert inv.AgentRecord is records.AgentRecord
```

- [ ] **Step 3:** Run `uv run pytest servers/agents-mcp scripts/test_agent_inventory.py -q`. Expected: FAIL, `No module named 'f0_agents_mcp.records'`.
- [ ] **Step 4:** Move the code. No logic change, no renamed symbol.
- [ ] **Step 5:** Run the same command. Expected: PASS, with the same number of tests as before plus one.
- [ ] **Step 6:** `mypy` is strict on server packages and the script was not under it. Add the annotations it asks for without changing behaviour. Run the three gates.
- [ ] **Step 7:** Commit: `refactor(agents): move the inventory reads into a package the script imports`.

---

### Task 2: The three new reads and the agent-table merge

**Files:**
- Modify: `servers/agents-mcp/f0_agents_mcp/records.py`, `servers/agents-mcp/f0_agents_mcp/collect.py`
- Create: `servers/agents-mcp/f0_agents_mcp/inventory.py`
- Test: `servers/agents-mcp/tests/test_records.py`, `servers/agents-mcp/tests/test_collect.py`, `servers/agents-mcp/tests/test_inventory.py`

**Interfaces:**
- `AgentRecord` gains, appended with defaults: `created: str = ""`, `last_sign_in: str = ""`, `tenant_wide_grant: str = "unknown"`, `entra_agent_id: str = ""`. `last_sign_in` is `""` when not read, `"never"` when read and absent, else an ISO time. `tenant_wide_grant` is `"true"`, `"false"` or `"unknown"`.
- `inventory.py` produces:

```python
READS = ("agent_table", "process_signals", "principals", "agent_identities", "roles",
         "app_permissions", "owners", "sponsors", "grants", "agent_users", "sign_ins")
READ_PERMISSION: dict[str, str]   # read name -> the permission the design's table names

@dataclass(frozen=True)
class Snapshot:
    records: tuple[AgentRecord, ...]
    coverage: frozenset[str]      # the READS that succeeded
    notes: tuple[str, ...]        # one redacted note per read that failed
    collected_at: str             # ISO, UTC

async def collect_snapshot(gc: Any, *, days: int = 7, now: datetime | None = None) -> Snapshot
def merge_agent_table(endpoint: list[AgentRecord], cloud: list[AgentRecord]) -> list[AgentRecord]
def process_id(tool: str, device: str, account: str) -> str   # "proc-" + 8 hex of sha256
```

- `collect_entra_agents` now also reports which optional reads succeeded. Change its return to `tuple[list[AgentRecord], str, frozenset[str]]`; the script ignores the third value.

Approach notes, where the signature leaves a choice:
- Grants: read `consentType` with `scope`. `tenant_wide_grant` is `"true"` when any of the agent's grants has `consentType == "AllPrincipals"`, `"false"` when grants were read and none has it.
- Sign-ins: `GET https://graph.microsoft.com/beta/reports/servicePrincipalSignInActivities` by absolute URL (see how the Purview server calls a beta path). Join on `appId`, take the newest `lastSignInActivity.lastSignInDateTime`.
- Agent table: keep reading `Name`, fall back to `AgentName` (Microsoft's documentation names the column `AgentName`; the script's live-shaped fixture has `Name`). Read `EntraAgentId` into `entra_agent_id`. A row with a device in `localAgentMetadata` is an endpoint agent. `merge_agent_table` folds a row whose `entra_agent_id` equals a cloud record's `agent_id` into that record (append its `mcp:` items to `reach`, add "also in Defender's agent table" to `notes`) and drops it from the endpoint list. A row with neither a device nor a matching identity becomes a cloud record with `platform` from the row and the note "no Entra identity found".
- `process_id` replaces the `Tool|DeviceName|AccountName` id for records the **server** builds. The script's register keeps its present id.

- [ ] **Step 1: Write the failing tests.** Names and what each asserts:
  - `test_grants_mark_a_tenant_wide_consent`: one `AllPrincipals` grant gives `"true"`; a `Principal` grant alone gives `"false"`; a failed grants read gives `"unknown"` and `"grants"` absent from coverage.
  - `test_sign_in_activity_joins_on_app_id_and_takes_the_newest`
  - `test_agent_with_no_sign_in_row_reads_never`
  - `test_sign_in_read_denied_leaves_last_sign_in_empty_and_out_of_coverage`
  - `test_agent_table_row_with_matching_entra_id_is_merged_not_duplicated`: assert total record count, the merged record's `reach` has the `mcp:` item, and no endpoint record has that id.
  - `test_agent_table_row_without_device_or_identity_is_a_cloud_agent`
  - `test_agent_name_column_falls_back_to_agentname`
  - `test_process_id_holds_no_account_or_device_name`: `process_id("n8n", "host-seeded", "acct-seeded")` matches `^proc-[0-9a-f]{8}$`.
  - `test_instructions_and_command_arguments_never_reach_a_record`: a row with `Instructions="seeded-prompt"` and `commandArgs=["--token", "seeded-secret"]`; assert neither string is in `repr(record)`.
  - `test_snapshot_lists_only_the_reads_that_succeeded`
- [ ] **Step 2:** Run `uv run pytest servers/agents-mcp -q`. Expected: FAIL on the new names.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** Run again. Expected: PASS. Run `uv run pytest scripts/test_agent_inventory.py -q`: PASS, and `test_write_register_*` shows the four new columns last.
- [ ] **Step 5:** Three gates, then commit: `feat(agents): read grant consent, sign-in activity and the agent table's Entra id`.

---

### Task 3: The rules

**Files:**
- Create: `servers/agents-mcp/f0_agents_mcp/rules.py`
- Test: `servers/agents-mcp/tests/test_rules.py`

**Interfaces:**
- Consumes: `AgentRecord`, `Snapshot.coverage`.
- Produces:

```python
TAKEOVER_ROLES: frozenset[str]
TAKEOVER_PERMISSIONS: frozenset[str]
IDLE_DAYS = 90

@dataclass(frozen=True)
class Rule:
    key: str                 # e.g. "unowned_with_reach"
    title: str
    severity: Severity
    applies_to: str          # "endpoint" | "cloud"
    needs: frozenset[str]    # READS this rule cannot be evaluated without
    action: str              # one sentence for recommended_action

RULES: tuple[Rule, ...]      # the nine rows of the design's table, in that order

def matched(record: AgentRecord, coverage: frozenset[str], now: datetime) -> list[Rule]
def severity_of(record: AgentRecord, coverage: frozenset[str], now: datetime) -> Severity
def not_evaluated(coverage: frozenset[str]) -> list[Rule]
def owner_state(record: AgentRecord, coverage: frozenset[str]) -> str   # "owned" | "unowned" | "unknown"
```

`severity_of` is the highest matched rule, `info` when none matches. `owner_state` is `"unknown"` when the record has no owner and `"sponsors"` is not in coverage; an unknown owner matches the two unowned rules one severity step lower (high becomes medium, medium becomes low).

- [ ] **Step 1: Write the failing tests**, one per row of the design's table plus:
  - `test_role_on_the_agents_user_account_counts_as_held_by_the_agent` (`agent-user-role:Global Administrator` in `reach`)
  - `test_idle_needs_both_an_old_creation_and_no_recent_sign_in`: created 100 days ago with sign-in 91 days ago is idle; created 30 days ago and `"never"` is not; created 100 days ago and `"never"` is.
  - `test_idle_is_not_evaluated_without_the_sign_in_read`: `matched` returns no idle rule and `not_evaluated(coverage)` includes it.
  - `test_no_owner_with_sponsors_unread_is_unknown_and_one_step_lower`
  - `test_severity_is_the_highest_matched_rule`
  - `test_takeover_lists_are_the_agreed_ones`: equality against the lists in Global Constraints.
- [ ] **Step 2:** Run `uv run pytest servers/agents-mcp/tests/test_rules.py -q`. Expected: FAIL, module missing.
- [ ] **Step 3:** Implement. `reach` is the existing `"; "`-joined string of `role:`, `permission:`, `delegated:`, `agent-user-role:` and `mcp:` items; parse it with one helper.
- [ ] **Step 4:** PASS, three gates, commit: `feat(agents): risk rules over an inventory snapshot`.

---

### Task 4: The four tools

**Files:**
- Create: `servers/agents-mcp/f0_agents_mcp/tools.py`
- Test: `servers/agents-mcp/tests/test_tools.py`

**Interfaces:**
- Consumes: `Snapshot`, `rules`.
- Produces, all pure and synchronous:

```python
def get_agent_summary(snap: Snapshot, now: datetime) -> list[Finding]
def list_endpoint_agents(snap: Snapshot, now: datetime, kind: str = "all",
                         risk: str = "any", limit: int = 25) -> list[Finding]
def list_cloud_agents(snap: Snapshot, now: datetime, risk: str = "any",
                      limit: int = 25) -> list[Finding]
def get_agent(snap: Snapshot, now: datetime, agent_id: str) -> list[Finding]

ENDPOINT_KINDS = ("all", "coding_agent", "chat_app", "model_runner", "automation", "other")
ENDPOINT_RISKS = ("any", "auto_approve", "on_server", "has_tool_servers")
CLOUD_RISKS = ("any", "unowned", "privileged", "tenant_wide_grant", "idle", "disabled")
```

Finding shape, from the design: `finding_type` is `risk` when a rule matches and `posture` otherwise; entity kind `service_principal` (cloud) or `app` (endpoint) with the id the list prints; evidence keys exactly `agent_kind`, `owner`, `device`, `device_type`, `auto_approve`, `tool_servers`, `last_seen` for an endpoint agent and `platform`, `owner`, `status`, `roles`, `permissions`, `delegated`, `last_sign_in`, `created` for a cloud agent; `observed_at` is `snap.collected_at`. Multi-valued evidence shows five items then `+N more`; `get_agent` shows fifty. `privileged` lists the agents matching the takeover rule.

- [ ] **Step 1: Write the failing tests.**
  - `test_summary_leads_with_the_inventory_counts` (by kind and by source; no owner or device name anywhere in the summary's findings)
  - `test_summary_has_one_finding_per_rule_with_members_and_names_the_list_call`
  - `test_summary_says_which_rules_were_not_evaluated_and_why`
  - `test_summary_reports_a_denied_read_as_a_missing_permission` (uses `Finding.permission_missing("agents", READ_PERMISSION[read], ...)`)
  - `test_summary_count_equals_the_list_for_every_risk`: parametrised over every rule; build 40 members and compare the summary's count with the list's `total` in its "showing M of N" note at `limit=25`.
  - `test_lists_sort_by_severity_then_newest_and_cut_after_sorting`
  - `test_risk_any_returns_agents_no_rule_matches_as_posture`
  - `test_bad_kind_or_risk_returns_one_guidance_finding`
  - `test_long_reach_is_capped_at_five_in_lists_and_fifty_in_get_agent`
  - `test_get_agent_finds_endpoint_cloud_and_process_ids`
  - `test_get_agent_unknown_id_is_a_finding`, `test_get_agent_rejects_an_id_with_other_characters` (ids match `^[A-Za-z0-9-]{1,64}$`)
  - `test_secret_like_values_do_not_survive_rendering`: a tool-server name `https://seeded.example/mcp?key=seeded-secret`, rendered through `redact_finding`; assert `seeded-secret` is absent.
  - `test_empty_snapshot_says_no_agents_found_not_nothing`
- [ ] **Step 2:** Run `uv run pytest servers/agents-mcp/tests/test_tools.py -q`. Expected: FAIL, module missing.
- [ ] **Step 3:** Implement. Use `clamp_limit` and `more_available_finding` from `core`.
- [ ] **Step 4:** PASS, three gates, commit: `feat(agents): summary, two lists and a detail tool over the snapshot`.

---

### Task 5: The server, its cache and its wiring

**Files:**
- Create: `servers/agents-mcp/f0_agents_mcp/server.py`, `servers/agents-mcp/README.md` (follow `servers/_TEMPLATE.md`), `servers/agents-mcp/.env.agents.example`, `servers/agents-mcp/tests/test_server.py`, `evals/agents/tasks.yaml`, `scripts/live_smoke_agents.py`
- Modify: `servers/agents-mcp/f0_agents_mcp/inventory.py` (the cache), `evals/run.py` (`SERVER_MODULES`), `evals/test_eval_coverage.py` (`SERVERS`), `evals/test_combined.py` (server list and count), `integrations/pi/mcp.json`, `integrations/hermes/config.example.yaml`, `integrations/hermes/distribution/config.yaml`, `examples/mcp/*.json`, `opencode.json`, and every doc that states the totals

**Interfaces:**
- `inventory.py` gains:

```python
class SnapshotCache:
    def __init__(self, ttl_seconds: float = 300.0, clock: Callable[[], float] = time.monotonic) -> None
    async def get(self, collect: Callable[[], Awaitable[Snapshot]]) -> Snapshot
```

  Concurrent callers share one collection (an `asyncio.Lock`). A collection that raises is not cached.
- `server.py`: `mcp = MCPServer("f0-agents")`; tools `get_agent_summary()`, `list_endpoint_agents(kind: Literal[...] = "all", risk: Literal[...] = "any", limit: int = 25)`, `list_cloud_agents(risk: Literal[...] = "any", limit: int = 25)`, `get_agent(agent_id: str)`.

Docstrings are what the model routes on. Write each as one sentence on when to use it and what it returns, and say in `list_cloud_agents` that it is about AI agents, not all service principals, and in `list_endpoint_agents` that it is an inventory, not a hunt.

- [ ] **Step 1: Write the failing tests.**
  - `test_cache_collects_once_within_the_ttl_and_again_after_it` (injected clock)
  - `test_cache_shares_one_collection_between_concurrent_callers`
  - `test_cache_does_not_keep_a_collection_that_raised`
  - `test_server_registers_exactly_four_tools_with_closed_enums` (as `servers/defender-mcp/tests/test_tools.py` checks its enums)
  - `test_every_tool_is_read_only_and_guarded` is covered by `core/tests/test_tool_boundary.py`; confirm it picks the new server up.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement the cache and the server. `.env.agents.example` lists the three variables and the permission table from the design, with the sponsors note. `live_smoke_agents.py` follows `scripts/live_smoke_entra.py` and prints counts and finding types by default, names only with `--show-names`.
- [ ] **Step 4:** `evals/agents/tasks.yaml`: at least ten tasks, at least two per tool, pinning `risk` and `kind`, with confusers whose right answer is another server's tool ("who holds Global Administrator" is `list_privileged_role_assignments`; "hunt for processes named ollama" is `hunt`). Register the server in `evals/run.py` and `evals/test_eval_coverage.py`; update the list and the count in `evals/test_combined.py`.
- [ ] **Step 5:** Wiring. Add `f0-agents` to every template the drift guard names; run `uv run pytest integrations -q` until it passes. Run `uv run python scripts/gen_docs.py`.
- [ ] **Step 6:** Totals. Find every statement of the old totals with `grep -rn -e "nine" -e "59" --include=*.md --include=*.py .` and correct the ones that count servers or tools (ten servers, 63 tools). Update the Platform Integrations table and the Architecture tree in `CLAUDE.md`, the README status, the user guide's support matrix and `CHANGELOG.md` (`[Unreleased]`, Added).
- [ ] **Step 7:** PASS on all three gates. Commit: `feat(agents): add the f0-agents server and wire it into the runtimes`.

---

### Task 6: Routing controls that take several tools

**Files:**
- Modify: `evals/routing_controls.py`, `evals/tests/test_routing_controls.py`, `evals/README.md`

**Interfaces:**
- `run --without TOOL` may be given more than once.
- `run --placebo NAME` may be given more than once; add a fourth neutral tool so four can stand in for the four new ones. Each placebo is inserted where the registry holds the tool named by the matching `--at`.

- [ ] **Step 1:** Failing tests: `test_without_accepts_several_tools`, `test_four_placebos_replace_four_tools_in_place`, `test_placebo_and_at_counts_must_match`.
- [ ] **Step 2:** Run `uv run pytest evals/tests/test_routing_controls.py -q`. Expected: FAIL.
- [ ] **Step 3:** Implement; document the new form in `evals/README.md`.
- [ ] **Step 4:** PASS, gates, commit: `feat(evals): routing controls for several tools at once`.

---

### Task 7: Measure routing (controller, local models, not CI)

No code. Run by the controller against `http://127.0.0.1:8080/v1`, on `Inkling-2-Mini-512K` and `Qwen4-35B-A3B-512K`, three runs a task.

- [ ] **Step 1:** The server's own eval: `uv run python -m evals.run --server agents` on both models. Every tool's tasks should pass in at least two of three runs; a tool that does not gets its docstring or schema fixed (back to Task 5) before going on.
- [ ] **Step 2:** Combined registry, task by task, three conditions: without the four tools; with them; with four neutral tools in their places.
- [ ] **Step 3:** `routing_controls compare` for each pair. Record in `evals/AGENTIC.md` a table like the `get_incident` one: correct runs, and tools losing more than one run, per condition and model.
- [ ] **Step 4:** Report to the operator. The four tools are acceptable when they do no worse than the neutral set on both models. A worse result goes to the operator with the tasks that moved; it is not waved through.
- [ ] **Step 5:** Commit the write-up: `docs(evals): routing with the agent tools against neutral controls`.

---

### Task 8: The skill and its scenario

**Files:**
- Create: `skills/agents/review-agent-inventory/SKILL.md`, `.opencode/skills/review-agent-inventory` (symlink, as the others), `evals/scenarios/agents-review-agent-inventory.yaml`
- Modify: whatever `uv run python scripts/gen_docs.py` rewrites

Follow an existing skill of the same weight (`skills/intune/coverage-gap-review/SKILL.md`) for format and `evals/scenarios/intune-coverage-gap-review.yaml` for the scenario. Description at most 60 characters.

The skill's content, which the tools cannot carry:
- Start with `get_agent_summary`; take every count from it and never add up list rows.
- What each value means: auto-approve (the agent runs tools without asking its user); owner against sponsor; a process-signal row is a lead to verify, not an inventory fact; reach is what the agent could do, not what it did.
- "Not evaluated" and "owner unknown" are reported as such, never as zero or as "unowned".
- What the answer contains: the totals, each high finding by agent, what was not collected, and one next step per high finding. No write action exists.

- [ ] **Step 1:** Write the scenario first, with invented agents covering one of each high rule and one read that failed.
- [ ] **Step 2:** `uv run pytest skills evals -q`. Expected: FAIL (skill missing from the catalog and the symlink set).
- [ ] **Step 3:** Write the skill, add the symlink, run `gen_docs`.
- [ ] **Step 4:** PASS, gates. Controller runs the scenario with the answer eval on both models and adds its row to `evals/AGENTIC.md`.
- [ ] **Step 5:** Commit: `feat(skills): review-agent-inventory`.

---

### Task 9: Live test (operator-gated; controller only)

Needs `.env.agents`, which the operator creates, and the operator's go-ahead at that moment.

- [ ] **Step 1:** `uv run python scripts/live_smoke_agents.py`. Output stays in the scratchpad.
- [ ] **Step 2:** Record, without names: which reads succeeded; how long one collection took; whether `AgentsInfo` rows carry `Name` or `AgentName`, and whether any row has an `EntraAgentId`; whether sign-in activity is readable.
- [ ] **Step 3:** Fix forward any field-name mismatch, each with a contract test. If one collection takes more than twenty seconds, split the endpoint and cloud halves into two cached snapshots.
- [ ] **Step 4:** Mark the server live-validated in its README and in `CLAUDE.md`, stating what the live test did not cover. Commit.

## Rulings made while planning

- No `errors.py`. Graph failures inside a collection already degrade to notes and coverage; the summary turns a denied read into `Finding.permission_missing`. A whole-collection failure is left to `guarded_tool`.
- No `AgentsConfig` class in `core`. Like Entra and Defender, the server uses `PlatformConfig.from_env` with its own prefix, so recipe step 1 has nothing to add.
- The script's register gains four columns at the end. The design says the script keeps its register files; appended columns were judged compatible with that.
- Process signals are collected with every snapshot. The design is amended to say so.
