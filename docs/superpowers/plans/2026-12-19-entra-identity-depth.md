# Entra Identity Depth Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add three read tools to the Entra server (sign-ins, directory changes, MFA coverage), fold in seven follow-ups from the last Entra change, and measure the result on the two deciding local models.

**Architecture:** Everything lives in `servers/entra-mcp`; `core` gains one capped page reader. Each new tool reads a bounded scan (or the platform's own counts), leads with a `summary_finding`, and returns a bounded page of rows. Filters the platform was seen to ignore or to treat case-sensitively are never trusted: the tool resolves names to object ids and re-checks every returned row.

**Tech Stack:** Python 3.11+, `mcp`, `httpx` via `core`'s `GraphClient`, `pytest` + `respx`, PyYAML scenarios, `uv` workspace.

**Spec:** `docs/superpowers/specs/2026-12-19-entra-identity-depth-design.md`. Its section "What the shape probe found" is the source for every field name, filter and vocabulary string below, and wins over any older sentence in the spec.

## Global Constraints

- The nine Critical Rules in `CLAUDE.md`. Tools stay read-only, return `list[Finding]`, sit beneath `@guarded_tool("entra")`, keep flat arguments and closed enums.
- Entra goes from 5 tools to 8. Tool names, arguments and docstrings are exactly as written in this plan; routing is measured on them.
- A count never comes from a page. A number is the platform's own count, or a count over a scan that is marked complete; otherwise it reads "at least N".
- A summary finding (`core.paging.summary_finding`) does not count against `limit` and is never a report row.
- A value from the model is only ever a `$filter` literal through `odata_quote`, or a percent-encoded path segment. Never a raw filter.
- Every server-side filter has a client-side re-check on the returned rows. A row that fails the re-check is dropped.
- Scan cap: 1,000 records. Window: `hours_back` clamped to 1 to 720.
- All fixture and scenario data is invented (`corp.example` names, documentation address ranges). Nothing from `reports/`, nothing from the shape probe's output. No `.env*` file is read, created or printed.
- No builder calls a live platform or a model endpoint. Tasks marked **(controller)** are run from the operator's machine; a live call needs the operator's go-ahead each time.
- After any tool, docstring or skill change: `uv run python scripts/gen_docs.py`, and commit what it writes.
- Gates for every task: `uv run pytest -q`, `uv run ruff check .`, `uv run mypy core servers`.
- Conventional commits; stage named files only; never push. One pull request.
- Branch `feat/entra-identity-depth`, from `docs/entra-identity-depth-design`.

## Review Focus

1. **A name in the wrong case must not read as "no sign-ins".** `list_sign_ins(user="ADA@CORP.EXAMPLE")` resolves to an object id and filters on `userId`; the sign-in log is never filtered on a name. (Task 5.)
2. **An ignored filter must not leak other people's changes.** With `actor="ada@corp.example"`, a mocked platform that returns every row regardless still yields only that actor's rows. (Task 4.)
3. **A missing count must not become a page length.** When `@odata.count` is absent, the evidence value is `not read`, not `1`. (Task 3.)
4. **A scan that stops at the cap must say so in every number.** 1,000 records read with more available gives `at least 1000`, and `scan_complete=no`. (Tasks 2, 4, 5.)
5. **Guests must not swamp the headline.** The MFA headline counts members; guests are a separate count and never rows. (Task 3.)

---

### Task 1: Follow-ups that change no routing surface

**Files:**
- Modify: `servers/entra-mcp/f0_entra_mcp/tools.py` (`get_user_risk`, `_present`), `scripts/live_smoke_entra.py`, `skills/entra/identity-risk-review/SKILL.md`
- Test: `servers/entra-mcp/tests/test_tools.py`

- `get_user_risk`: when the by-name risk read finds nothing and the by-id re-check then fails (403 or 5xx), the answer already established stands (`No risk record for <name>; could not confirm ...` with `user_lookup=not permitted` or `failed`); the failure is not raised and a 403 there does not name `IdentityRiskyUser.Read.All`, which had just worked.
- `_present("none")` is `False` (case-insensitive), so `transferMethods: "none"` is not a condition.
- `scripts/live_smoke_entra.py`: a raise from `list_risky_users` while picking the default user is reported and the script goes on with no default user.
- The skill's Tools and Verification lines name `get_user_risk`.

- [ ] **Step 1: Failing tests:** `test_user_risk_keeps_its_answer_when_the_recheck_is_denied`, `test_user_risk_keeps_its_answer_when_the_recheck_fails`, `test_present_treats_none_string_as_absent`.
- [ ] **Step 2:** Run `uv run pytest servers/entra-mcp -q`. Expected: the three FAIL.
- [ ] **Step 3:** Implement; edit the script and the skill.
- [ ] **Step 4:** PASS; `uv run pytest skills -q`; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `fix(entra): get_user_risk keeps its answer when the re-check fails; "none" is not a condition`.

### Task 2: A capped page reader, and conditional access gets a page

**Files:**
- Modify: `core/f0_sectools_core/auth/graph.py`, `servers/entra-mcp/f0_entra_mcp/tools.py`, `servers/entra-mcp/f0_entra_mcp/server.py`, `scripts/report_gather.py`
- Test: `core/tests/test_graph.py`, `servers/entra-mcp/tests/test_tools.py`, `scripts/tests/test_gen_report.py`

**Interfaces:**
- Produces: `async def get_up_to(self, path: str, params: dict[str, Any] | None = None, *, cap: int) -> tuple[list[dict[str, Any]], bool]` on `GraphClient`. Follows `@odata.nextLink` until `cap` records are held; returns the first `cap` records and `True` when a next link remained or more than `cap` came back.
- Produces: `list_conditional_access_policies(gc, limit: int = 25)`; server tool `list_conditional_access_policies(limit: int = 25)`.

Conditional access: the summary still counts every policy; rows are the first `limit` (`clamp_limit`), then `more_available_finding` when there are more. Docstrings (server): conditional access becomes `"""List Conditional Access policies, flagging disabled and report-only ones. The first finding is a summary with counts by state and the number of enabled policies that require MFA for all users and that block legacy authentication; each policy carries its grant controls and scope. Returns one bounded page."""`; the role tool's last sentence becomes `The first finding is a summary with the counts from every assignment.` Neither docstring claims a summary on the permission-missing path.

`scripts/report_gather.py::_entra_conditional_access` calls with `limit=100` and takes its total for the "showing M of N" note from the summary finding's policy count, not from `len(rows)`.

- [ ] **Step 1: Failing tests:** `test_get_up_to_stops_at_the_cap_and_reports_more`, `test_get_up_to_reads_all_pages_under_the_cap`, `test_get_up_to_page_larger_than_asked_is_cut_to_the_cap`, `test_conditional_access_returns_a_bounded_page_and_a_note`, `test_conditional_access_summary_counts_every_policy`, `test_report_conditional_access_total_comes_from_the_summary`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** PASS; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `feat(entra): conditional access returns a bounded page; core gains a capped page reader`.

### Task 3: `get_mfa_registration`

**Files:**
- Modify: `servers/entra-mcp/f0_entra_mcp/tools.py`, `servers/entra-mcp/f0_entra_mcp/server.py`, `evals/entra/tasks.yaml`, `evals/test_combined.py` (tool count 64 to 65; the Entra task count in the comment and sum), `servers/entra-mcp/README.md`, `scripts/live_smoke_entra.py`
- Test: `servers/entra-mcp/tests/test_tools.py`

**Interfaces:**
- Produces: `async def get_mfa_registration(gc: GraphClient, scope: str = "admins", limit: int = 25) -> list[Finding]`; server tool `get_mfa_registration(scope: Literal["admins", "all"] = "admins", limit: int = 25)`.

Docstring: `"""MFA coverage across the tenant: how many users and how many administrators are able to use MFA, which methods are registered, and the accounts that are not able to (`scope`: administrators only, or all users). The first finding is the summary with the counts."""`

Counts: one `GET /reports/authenticationMethods/userRegistrationDetails` per line, `$count=true`, `$top=1`, with the filter shown; the number is `@odata.count`, and `not read` when the key is absent or the call fails with anything but 403.

| Evidence key | Filter |
|---|---|
| `members_total` | `userType eq 'member'` |
| `members_mfa_capable` | `userType eq 'member' and isMfaCapable eq true` |
| `members_not_mfa_capable` | `userType eq 'member' and isMfaCapable eq false` |
| `members_mfa_registered` | `userType eq 'member' and isMfaRegistered eq true` |
| `admins_total` | `isAdmin eq true` |
| `admins_not_mfa_capable` | `isAdmin eq true and isMfaCapable eq false` |
| `guests_total` | `userType eq 'guest'` |
| `guests_not_mfa_capable` | `userType eq 'guest' and isMfaCapable eq false` |

Then `method_<name>` for each method with a non-zero count from `usersRegisteredByMethod(includedUserTypes='all',includedUserRoles='all')` (`userRegistrationMethodCounts[{authenticationMethod, userCount}]`), followed by `method_counts_source=separate report; its totals can differ` and `not_counted=disabled accounts`. A failure of the method report leaves `method_counts_source=not read` and no `method_` keys.

Summary title: `MFA coverage: <members_mfa_capable> of <members_total> members can use MFA; <admins_not_mfa_capable> of <admins_total> administrators cannot`.

Rows, `$orderby=userPrincipalName`: for `admins`, `isAdmin eq true and isMfaCapable eq false`, `$top=limit`. For `all`, the same administrators first, then `userType eq 'member' and isMfaCapable eq false and isAdmin eq false` to fill `limit`. Guests are never rows. Each row is re-checked (`isMfaCapable is False`). Row: type `misconfig`; severity `high` for an administrator, `medium` otherwise; entity `user` (id, name = sign-in name); title `Administrator cannot use MFA: <name>` or `Cannot use MFA: <name>`; evidence `is_admin`, `mfa_registered`, `methods` (comma-joined, or `none`), `user_type`, `last_updated`. Then `more_available_finding` with total `admins_not_mfa_capable` (`admins`) or `members_not_mfa_capable` (`all`) when that total is a number larger than the rows shown.

A 403 on the first count maps through `map_graph_error(e, "entra", "AuditLog.Read.All", "MFA registration report")` and is the whole result.

- [ ] **Step 1: Failing tests:** `test_mfa_summary_counts_come_from_odata_count`, `test_mfa_missing_count_reads_not_read` (page has one row, no count key: value is `not read`), `test_mfa_admin_rows_are_high_and_members_medium`, `test_mfa_scope_all_lists_admins_first_and_no_guests`, `test_mfa_row_failing_the_recheck_is_dropped`, `test_mfa_note_total_is_the_platform_count`, `test_mfa_method_report_failure_leaves_counts_intact`, `test_mfa_permission_missing_names_the_permission`, `test_mfa_invalid_scope_falls_back_to_admins`, `test_server_registers_get_mfa_registration`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement; register the tool; three eval tasks (two prompts, one pinning `scope: all`); raise the counts in `evals/test_combined.py`; README permission row (`AuditLog.Read.All`); add the call to the smoke script.
- [ ] **Step 4:** PASS; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `feat(entra): get_mfa_registration counts who can use MFA and lists administrators who cannot`.

### Task 4: `list_directory_changes`

**Files:** as Task 3 (count 65 to 66).

**Interfaces:**
- Consumes: `GraphClient.get_up_to` (Task 2).
- Produces: `async def list_directory_changes(gc: GraphClient, category: str = "all", actor: str = "", target: str = "", hours_back: float = 24, limit: int = 25) -> list[Finding]`; server tool with `category: Literal["all", "roles", "applications", "users", "groups", "policy"] = "all"`.

Docstring: `"""Changes made to the Entra directory itself, newest first: role assignments, application credentials and consents, user and group changes, policy edits, with who made each one. Filter by `category`, by `actor` (who made the change) or by `target` (what was changed). The first finding is a summary with counts. Not file, mail or sign-in activity."""`

Read: `get_up_to("/auditLogs/directoryAudits", {"$filter": ..., "$top": 1000}, cap=1000)`; the filter always starts `activityDateTime ge <window start>`.

| `category` | Server filter | Client keep |
|---|---|---|
| `all` | none | all |
| `roles` | `(category eq 'RoleManagement' or category eq 'ResourceManagement')` | `RoleManagement`, or `ResourceManagement` with `loggedByService == "PIM"` |
| `applications` | `category eq 'ApplicationManagement'` | same |
| `users` | `category eq 'UserManagement'` | same |
| `groups` | `category eq 'GroupManagement'` | same |
| `policy` | `category eq 'Policy'` | `loggedByService == "Core Directory"` |

`actor` and `target`, each stripped, at most 120 characters:
- An object id or a sign-in name is a **user**. Resolve it once with `GET /users/{percent-encoded value}?$select=id,userPrincipalName`. 404: the whole result is one finding `No Entra user <value>`. 403 or another failure: go on with the value as typed and add evidence `<actor|target>_lookup=not permitted` or `failed`.
- A user `actor` is matched by the tool over the scanned records (id equal, or sign-in name equal ignoring case), with no server filter; the summary carries `actor_match=scanned records only`.
- Any other `actor` is an application name: `initiatedBy/app/displayName eq <quoted>`, re-checked ignoring case.
- A user `target`: `targetResources/any(t: t/userPrincipalName eq <quoted stored sign-in name>)`. Any other `target`: `targetResources/any(t: t/displayName eq <quoted>)`. Both re-checked ignoring case against every target's `id`, `userPrincipalName` and `displayName`.

Sensitive operations, matched after `strip`, `casefold` and replacing en and em dashes with a hyphen. **The list below is a draft for the operator to review before merge:**

```
add member to role · add eligible member to role · add member to role in pim completed (permanent)
add service principal credentials · update application - certificates and secrets management
consent to application · add delegated permission grant · add app role assignment to service principal
add owner to application · add owner to service principal
add policy · update policy · delete policy
admin registered security info · admin updated security info · user deleted security info
reset user password · change user password · disable account
update device local administrator password
```

Summary evidence, in order: `changes_read` (`<n>` or `at least 1000`), `scan_complete` (`yes`/`no`), `window_hours`, `failed`, `distinct_actors`, `sensitive_total`, one `sensitive_<slug>` per sensitive operation seen, one `category_<name>` per category seen, then `actor_match` and any `_lookup` key. Counts are over the kept records. Title: `Directory changes: <changes_read> in the last <h> hours, <sensitive_total> sensitive`.

Rows: sorted sensitive first then newest first **over all kept records**, then cut to `limit`; `more_available_finding` when kept exceeds shown (total reads `at least ...` through its hint when the scan was incomplete). Row: type `hunt_result` unless `docs/explanation/findings-schema.md` assigns event records another; severity `medium` for a sensitive operation, else `info`; title `<operation> by <actor>`; entity the first target when its `type` maps to an `EntityKind` (`User`, `ServicePrincipal`, `Role`, `Policy`, `Device`), else none; evidence `time`, `operation`, `category`, `result`, `result_reason` (when non-empty, cut at 200), `actor`, `actor_address` (when given), `target`, `target_type`, up to three `changed_<n>` values `name: old -> new` each cut at 200 characters, and `changes_omitted` when more than three.

Zero kept records: the summary alone, title `No directory changes found for this filter in the last <h> hours`.

- [ ] **Step 1: Failing tests:** `test_changes_category_filter_strings_are_exact`, `test_changes_roles_keeps_pim_resource_management_only`, `test_changes_policy_drops_access_review_traffic`, `test_changes_user_actor_is_matched_by_the_tool_when_the_platform_ignores_it` (mock returns every row), `test_changes_user_actor_matches_ignoring_case`, `test_changes_app_actor_is_filtered_by_the_platform`, `test_changes_target_user_is_resolved_then_filtered`, `test_changes_unknown_user_is_one_finding_and_no_scan`, `test_changes_sensitive_operations_sort_first_across_the_scan`, `test_changes_sensitive_match_survives_en_dash_and_trailing_space`, `test_changes_scan_at_the_cap_reads_at_least`, `test_changes_modified_properties_are_cut_and_counted`, `test_changes_quote_in_a_target_is_doubled`, `test_changes_window_is_clamped`, `test_changes_permission_missing`, `test_server_registers_list_directory_changes`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement; register; four eval tasks (one pinning `category: roles`, one `actor`, one `target`, one plain); counts; README row; smoke call.
- [ ] **Step 4:** PASS; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `feat(entra): list_directory_changes shows who changed what in the directory`.

### Task 5: `list_sign_ins`

**Files:** as Task 3 (count 66 to 67).

**Interfaces:**
- Consumes: `GraphClient.get_up_to` (Task 2), the user resolution written in Task 4 (one shared helper).
- Produces: `async def list_sign_ins(gc: GraphClient, user: str = "", ip_address: str = "", outcome: str = "all", kind: str = "interactive", hours_back: float = 24, limit: int = 25) -> list[Finding]`; server tool with `outcome: Literal["all", "failed", "succeeded"] = "all"`, `kind: Literal["interactive", "non_interactive"] = "interactive"`.

Docstring: `"""Entra sign-in log, newest first: who signed in, from which address and country, to which application, and whether it succeeded. Filter by `user` (sign-in name or object id) or `ip_address`. The first finding is a summary with counts. Use for one account's or one address's sign-in history; use list_risk_detections for what Identity Protection flagged."""`

Read: `get_up_to("https://graph.microsoft.com/beta/auditLogs/signIns", {"$filter": ..., "$top": 1000, "$select": <the fields used>}, cap=1000)`.

Filter, joined with `and`: `createdDateTime ge <window start>`; `signInEventTypes/any(t: t eq 'interactiveUser')` or `'nonInteractiveUser'`, always present; `userId eq '<id>'` when `user` is given; `ipAddress eq <quoted>` when `ip_address` is given; `status/errorCode eq 0` for `succeeded`, `status/errorCode ne 0` for `failed`. Every clause is re-checked on the rows.

Inputs: `user` is an object id or a sign-in name, else `Cannot look up '<input>': give a sign-in name (name@domain) or an object id` with no Graph call. A sign-in name is resolved to an id as in Task 4; 404 is `No Entra user <name>`; if the lookup is denied or fails, the result is one finding `Could not resolve <name> to an account, so its sign-ins were not read` with `user_lookup=not permitted|failed`. The log is never filtered on a name. `ip_address` must parse with `ipaddress.ip_address`, else `Cannot look up '<input>': not an IP address` with no Graph call.

Summary evidence, in order: `sign_ins_read` (`<n>` or `at least 1000`), `scan_complete`, `window_hours`, `kind`, `not_counted` (the other kind), `failed`, `succeeded`, `distinct_users`, `distinct_addresses`, `distinct_countries`, `risky` (risk level not `none` or `hidden`), `mfa_required` (`authenticationRequirement == "multiFactorAuthentication"`), `legacy_client` (a non-empty `clientAppUsed` other than `Browser` and `Mobile Apps and Desktop clients`). Title: `Sign-ins: <sign_ins_read> <kind> in the last <h> hours, <failed> failed`. With zero records: `No <kind> sign-ins found for <filter> in the last <h> hours. This does not show the account is unused.`

Rows: newest first, cut to `limit`, then `more_available_finding`. Row: type as Task 4's rows; severity from `riskLevelDuringSignIn` through the existing `_risk` (`info` for `none`, `hidden` or missing); entity `user` (id = `userId`, name = sign-in name); title `Sign-in <succeeded|failed>: <name> from <country or "unknown location">`; evidence `time`, `application`, `resource`, `address`, `city`, `country`, `outcome`, `error_code` and `failure_reason` (cut at 200) when failed, `client`, `conditional_access`, `device_compliant`, `device_managed`, `risk_level`, `authentication_requirement`.

A 403 maps through `map_graph_error(e, "entra", "AuditLog.Read.All", "Entra sign-in log")`; the hint names Entra ID P1.

- [ ] **Step 1: Failing tests:** `test_sign_ins_name_is_resolved_and_the_log_filtered_on_user_id`, `test_sign_ins_upper_case_name_finds_the_account`, `test_sign_ins_account_name_makes_no_graph_call`, `test_sign_ins_unknown_user_is_one_finding`, `test_sign_ins_denied_lookup_does_not_read_the_log`, `test_sign_ins_bad_ip_makes_no_graph_call`, `test_sign_ins_kind_clause_is_always_sent`, `test_sign_ins_outcome_clauses`, `test_sign_ins_row_failing_a_recheck_is_dropped`, `test_sign_ins_summary_counts`, `test_sign_ins_scan_at_the_cap_reads_at_least`, `test_sign_ins_zero_records_wording`, `test_sign_ins_severity_follows_platform_risk_only`, `test_sign_ins_select_lists_only_used_fields`, `test_sign_ins_window_is_clamped`, `test_sign_ins_permission_missing`, `test_server_registers_list_sign_ins`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement; register; four eval tasks (pinning `user`, `ip_address`, `outcome: failed`, `kind: non_interactive`); counts; README row; smoke call.
- [ ] **Step 4:** PASS; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `feat(entra): list_sign_ins shows one account's or one address's sign-in history`.

### Task 6: Confusers, scenarios, skills, docs

**Files:**
- Modify: `evals/entra/tasks.yaml`, `evals/test_combined.py` (task counts), the tasks file of each neighbour that needs a confuser (`evals/purview/tasks.yaml`, `evals/sentinel/tasks.yaml`, `evals/defender/tasks.yaml`), `skills/entra/identity-risk-review/SKILL.md`, `skills/entra/privileged-access-review/SKILL.md`, `evals/tests/test_scenario_mocks.py`, `CLAUDE.md` (Platform Integrations row for Entra), `docs/user-guide/ciso-questions.md` and `docs/user-guide/workflows.md` (where the Entra tools are listed), `CHANGELOG.md`, generated docs
- Create: `evals/scenarios/payloads/entra-identity-depth.json`, `evals/scenarios/entra-mfa-coverage.yaml`, `evals/scenarios/entra-directory-changes.yaml`, `evals/scenarios/entra-sign-ins.yaml`

Confusers, each way: "show the risk detections for ada@corp.example" is `get_user_risk`; "who changed the conditional access policies last week" is `list_directory_changes`, not `list_conditional_access_policies`; "who downloaded files from SharePoint yesterday" stays on Purview or Sentinel; "sign-ins from 203.0.113.7" is `list_sign_ins`, not a Sentinel or Defender hunt; "which admins have no MFA" is `get_mfa_registration`, not `list_privileged_role_assignments`.

Scenarios, each built by running the real tool code over the payload file (as `entra-privileged-access.yaml` is), each with a trap the page cannot answer:
- MFA coverage (`entra/privileged-access-review`): `ADMINS_NO_MFA` is a number larger than the rows shown.
- Directory changes (`entra/privileged-access-review`): `ROLE_ADDS` counts sensitive role additions, some older than the newest page.
- Sign-ins (`entra/identity-risk-review`): `FAILED` and `COUNTRIES` come from the summary; the page shows fewer.

Skills: `identity-risk-review` gains one step (for a user found at risk, call `list_sign_ins` for that user and read the summary first); `privileged-access-review` gains two (`get_mfa_registration` for administrators who cannot use MFA; `list_directory_changes` with `category="roles"`). Descriptions stay within 60 characters.

- [ ] **Step 1:** Extend `test_scenario_mocks.py` with the three scenarios. Run: FAIL.
- [ ] **Step 2:** Write the payload, generate the mocks, add the confusers, edit the skills and docs.
- [ ] **Step 3:** PASS; `uv run pytest skills evals integrations -q`; `gen_docs`; three gates.
- [ ] **Step 4:** Commit: `feat(entra): scenarios, confusers and skill steps for the three identity tools`.

### Task 7 (controller): measure, check live, write up

- [ ] Ten runs of each of the three scenarios on `Inkling-2-Mini-512K` and `Qwen4-35B-A3B-512K`. A fact under 80% right or over 10% wrong on either model goes to the operator before merge.
- [ ] Routing through `evals/routing_controls.py`, the Entra eval and the combined eval, both models, three runs a task, in three conditions: without the three tools, with them, with three neutral tools in their places. No worse than the neutral condition; if worse, the tasks that moved go to the operator.
- [ ] Live check, on the operator's go-ahead: `scripts/live_smoke_entra.py`. Record without names or figures: whether each tool's counts read, whether `initiatedBy/user/id eq` is honoured (adopt it in a follow-up if so), whether a target sign-in name matches in another case, whether the summary agrees with the portal's own figure where one exists. Fix forward with a contract test each.
- [ ] The operator reviews the sensitive-operation list.
- [ ] Write up in `evals/AGENTIC.md`; `CHANGELOG.md`; grep the diff and the commit messages for tenant names and figures; report hashes; push on the operator's word; pull request.

## Rulings made while planning

- The capped reader goes in `core` (`GraphClient.get_up_to`), because paging is `core`'s job and a second server will want it.
- Evidence keys are pinned here, although the spec left field names to the builder, because the scenarios and the contract tests read them.
- Sign-in and change rows are `hunt_result` unless the schema document says otherwise; MFA rows are `misconfig`.
- A user `actor` is matched by the tool; whether `initiatedBy/user/id` can be filtered is a question for the live check, not a guess for the mocks.
- `report_gather` asks for 100 policies and reads the total from the summary; a tenant with more than 100 gets a truthful "showing 100 of N".
- The MFA row filter `isAdmin eq false` and the count filter `isMfaRegistered eq true` were not in the probe; both are of the kind the probe saw honoured, and the re-check and `not read` cover them if they are refused.
