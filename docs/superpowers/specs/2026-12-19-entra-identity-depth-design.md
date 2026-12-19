# Design: Entra identity depth (sign-ins, directory changes, MFA registration)

**Status:** approved by the operator on 2026-12-19, then amended the same day from
the shape probe the operator authorised (section "What the shape probe found").
Where that section and an older sentence disagree, that section wins. Nothing is
built.

## Intent and why

The Entra server answers "who is risky", "who is privileged" and "what do the
conditional access policies say". It cannot answer the three questions an identity
investigation or an identity posture review turns on:

1. **What did this account do?** Where it signed in from, to what, whether it
   failed, whether MFA was satisfied.
2. **What changed in the directory?** Who was added to a role, which application
   got a new credential or a consent, which policy was edited.
3. **How much of the tenant has MFA?** How many users and how many administrators
   are registered, and which administrators are not.

The operator asked on 2026-12-19 to "bring Entra to what is needed" after a review
of what a capable model would lack for posture and investigation work. These three
are that list. They help a small local model as much as a hosted one, so the tool
surface does not fork (`CLAUDE.md`, "Cloud-model boundary").

The repo already says it has this: the Platform Integrations table lists "sign-ins"
under Entra's reads. The code has no such tool.

## What is true today (checked 2026-12-19)

- `servers/entra-mcp` has five tools, so three more reach the cap of eight.
- The app's Graph token carries `AuditLog.Read.All`, `Directory.Read.All`,
  `Policy.Read.All` and `UserAuthenticationMethod.Read.All`. It does not carry
  `Reports.Read.All`. Read from the token's `roles` claim; no tenant data was read.
- Microsoft's reference names `AuditLog.Read.All` as the least privilege for all
  three reads below. One Microsoft troubleshooting page says the registration
  report needs `Reports.Read.All`. Unresolved until the live check.
- `GraphClient` passes absolute URLs through, which is how Purview and the agents
  server reach `/beta`.
- `core/paging` already has `summary_finding`, `more_available_finding`, `is_row`
  and `clamp_limit` (maximum 100).

## What the shape probe found (2026-12-19)

Read-only calls to the five endpoints, on the operator's go-ahead. Field names,
types, platform vocabulary and status codes only. Each line is what the platform
did, not what its documentation says.

**Permissions.** All five endpoints answered 200 with the permissions the app
already holds. `Reports.Read.All` is not needed.

**Sign-ins (`/beta/auditLogs/signIns`).**
- Honoured: `userId eq`, `ipAddress eq`, `status/errorCode eq 0`, `ne 0`, `gt 0`,
  `signInEventTypes/any(t: t eq 'interactiveUser' | 'nonInteractiveUser')`,
  `riskLevelDuringSignIn ne 'none'`, several of these joined with `and`,
  `$select`, `$orderby createdDateTime asc`, a window 30 days back.
- **`userPrincipalName eq` is case-sensitive:** the stored spelling matches, the
  upper-cased one returns nothing with status 200. A name typed by a model would
  silently find no sign-ins.
- No total: `$count=true` is accepted and returns no count. Page size 1,000.
- Fields the rows need all exist: `createdDateTime`, `userPrincipalName`,
  `userId`, `appDisplayName`, `resourceDisplayName`, `ipAddress`,
  `location{city, countryOrRegion}`, `status{errorCode:int, failureReason}`,
  `clientAppUsed`, `conditionalAccessStatus` (`success`, `failure`,
  `notApplied`), `deviceDetail{isCompliant, isManaged}`,
  `riskLevelDuringSignIn` (`none`, `low`, `medium`, ...),
  `authenticationRequirement` (`singleFactorAuthentication`,
  `multiFactorAuthentication`), `signInEventTypes`, `isInteractive`.
  `status.failureReason` is free text. `mfaDetail` was null in every row seen.

**Directory changes (`/auditLogs/directoryAudits`).**
- Category strings, exact and **case-sensitive** (a lower-cased one returns
  nothing): `RoleManagement`, `ApplicationManagement`, `Policy`,
  `UserManagement`, `GroupManagement`, and also `ResourceManagement`, `Device`,
  `Authentication`, `DirectoryManagement`.
- Privileged Identity Management writes role activations under
  `ResourceManagement` as well as `RoleManagement` (`loggedByService eq 'PIM'`).
- Honoured: `category eq`, `category eq A or category eq B`, `result eq`,
  `loggedByService eq`, `activityDisplayName eq` and `startswith`,
  `initiatedBy/app/displayName eq`, `targetResources/any(t: t/displayName eq)`,
  the same with `startswith`, and `targetResources/any(t: t/userPrincipalName eq)`.
- **Accepted and not honoured: `initiatedBy/user/userPrincipalName eq` and
  `startswith`.** Status 200, rows that do not match.
- `$count` is refused (400). Newest first by default. The page came back larger
  than the `$top` asked for.
- Shape: `activityDateTime`, `activityDisplayName`, `category`, `result`,
  `resultReason`, `operationType`, `loggedByService`,
  `initiatedBy{user{userPrincipalName, displayName, id, ipAddress}, app{displayName}}`
  (one of the two is null), `targetResources[{displayName, userPrincipalName,
  type, id, modifiedProperties[{displayName, oldValue, newValue}]}]`.
- Operation names seen, from which the sensitive list is drawn: `Add member to
  role`, `Add eligible member to role`, `Add member to role in PIM completed
  (permanent)`, `Add service principal credentials`, `Update application –
  Certificates and secrets management ` (an en dash and a trailing space),
  `Consent to application`, `Add delegated permission grant`, `Add app role
  assignment to service principal`, `Add owner to application`, `Add owner to
  service principal`, `Add policy`, `Update policy`, `Admin registered security
  info`, `Admin updated security info`, `User deleted security info`, `Change
  user password`, `Update PasswordProfile`, `Disable account`, `Update device
  local administrator password`. The `Policy` category also carries Access
  Reviews traffic, which is not a policy edit.

**MFA reports.**
- `usersRegisteredByFeature` accepts only `includedUserRoles='all'` and
  `includedUserTypes='all'` here; `admin`, `privilegedAdmin`, `user`, `member`
  and `guest` are refused on v1.0 and beta. It cannot count administrators.
- `userRegistrationDetails` supports `$count=true` together with `$filter`, with
  no special header, and honours `isMfaCapable`, `isMfaRegistered`, `isAdmin`,
  `userType`, their combination, and `$orderby userPrincipalName`.
- **The two reports disagree:** the details report's count of all accounts and of
  MFA-capable accounts does not equal the feature report's. Inside the details
  report the numbers are consistent (capable plus not capable equals all).
- Details fields: `userPrincipalName`, `userDisplayName`, `userType` (`member`,
  `guest`), `isAdmin`, `isMfaCapable`, `isMfaRegistered`, `isPasswordlessCapable`,
  `methodsRegistered[str]`, `userPreferredMethodForSecondaryAuthentication`,
  `lastUpdatedDateTime`.

### What changes because of it

1. **`list_sign_ins` never filters on a sign-in name.** A name is resolved to an
   object id first, the way `get_user_risk` does, and the log is filtered on
   `userId`. That also lets the tool say "no such account" apart from "no
   sign-ins".
2. **`list_sign_ins` asks only for the fields it shows** (`$select`), which keeps
   a 1,000-record scan small.
3. **`list_directory_changes` matches `actor` itself,** over the scanned records,
   when the actor is a user; the platform's filter for it is not to be trusted.
   An application actor and every `target` match are filtered by the platform,
   with the usual backstop.
4. **`category="roles"`** is `RoleManagement`, plus `ResourceManagement` entries
   logged by PIM. **`category="policy"`** is `Policy` entries logged by the core
   directory, not Access Reviews. *(Changed 2026-12-19, after the review and
   Microsoft's activity reference: conditional access edits are logged by their
   own service, so the tool now keeps every `Policy` entry except those logged by
   Access Reviews and Terms of use.)*
   *(Changed 2026-12-19, live check: the platform's name filters for an
   application actor and for a target match the exact spelling, case included;
   see call 3. They are tried first and, when they keep nothing, the window is
   read again without them and matched by the tool.)*
5. **`get_mfa_registration` takes every count from one report,**
   `userRegistrationDetails` with `$count`, so the counts and the listed accounts
   cannot disagree. `usersRegisteredByFeature` is not used. "Administrator" is
   the report's `isAdmin`. `usersRegisteredByMethod` still gives the method mix,
   labelled as a separate report.
6. **Guests are counted apart from members.** A guest's MFA usually lives in
   their home tenant, so guests would swamp the "not capable" figure. The headline
   is members; the rows list administrators, then members; guests are a count,
   never rows.
7. Sensitive operations are matched after trimming, case-folding and normalising
   dashes, because the platform's own names carry an en dash and a trailing space.
8. The scan cap is "the first 1,000 records", read page by page, since a page is
   not always the size asked for.

## Goals

- Three new read tools, flat arguments, short closed enums, bounded output, each
  led by a summary whose numbers do not come from the page.
- The follow-ups wave 1 left for "the next Entra change", where they are cheap to
  do while the routing run is being paid for anyway.
- Measured on the two deciding local models before merge, by the Phase 3 rules
  (`docs/superpowers/specs/2026-12-06-phase3-tool-gaps-design.md`).

## Non-goals

- No write action. No new server. No change to `core/` beyond what a helper needs.
- No raw query argument (no OData filter string from the model).
- No new skill. Two existing skills gain one step each.
- No new report content. Report gathering changes only where a follow-up below
  would otherwise make a report figure wrong.
- Not in this change: stale and dormant accounts, guest inventory, application
  consent and credential inventory, a per-application sign-in filter,
  service-principal sign-ins (they have no user, so `user` would mean something
  else for them; the agents server already reads their last activity). Each is a
  different question; the server is at the cap after this.

## Anti-goals

- A summary that counts a page and reads as a total.
- A sign-in tool that returns "no sign-ins" in a way a model reads as "the account
  is unused" or "the account does not exist".
- A tool a small model confuses with Purview's `search_audit_log`, Sentinel's
  `search_office_activity` or Defender's `hunt`.
- Tenant figures, user names or addresses from the live check in any repo text.

## Constraints

- The nine Critical Rules; the Phase 3 "Rules for new tools"; one tool surface in
  both boundary modes.
- Every field and filter below rests on Microsoft's documentation, which has been
  wrong in both directions on this tenant before. The mocks encode a guess until a
  live payload is seen. A filter that is accepted is not thereby honoured: each
  server-side filter gets a client-side backstop.
- A live call needs the operator's go-ahead each time.
- Any docstring, argument or tool change: the Entra eval and the combined eval on
  both deciding models, judged against neutral controls.
- `uv run python scripts/gen_docs.py` after any tool or skill change, committed.

## Approaches

**A. Three focused tools on the Entra server (chosen).** One question each. Fits
the cap exactly, keeps credentials and permissions where they are, and each tool
can lead with its own summary.

**B. Lean on what exists.** Sign-ins are reachable through Defender advanced
hunting or Sentinel KQL when the tenant licenses and ingests them. Costs nothing
to build. Rejected: it depends on licensing nobody has checked, it needs a model
that writes KQL, and it gives nothing for directory changes or MFA coverage.

**C. One "identity activity" tool with a `kind` switch.** One name to route to.
Rejected: three different result shapes behind one tool is a polymorphic tool, and
the arguments that apply would depend on `kind`.

**D. A second Entra server.** Room for more than three tools. Rejected for now:
an eleventh server in every runtime for three tools; revisit when a fourth is
wanted.

The operator handed the choice over ("bring Entra to what is needed"); A is the
designer's pick.

## The three tools

Names, arguments and docstring wording are fixed here because the routing
measurement depends on them. Field names in the output are the builder's, within
the findings schema.

### `list_sign_ins`

```
list_sign_ins(
    user: str = "",
    ip_address: str = "",
    outcome: Literal["all", "failed", "succeeded"] = "all",
    kind: Literal["interactive", "non_interactive"] = "interactive",
    hours_back: float = 24,
    limit: int = 25,
)
```

Docstring: "Entra sign-in log, newest first: who signed in, from which address and
country, to which application, and whether it succeeded. Filter by `user` (sign-in
name or object id) or `ip_address`. The first finding is a summary with counts.
Use for one account's or one address's sign-in history; use
list_risk_detections for what Identity Protection flagged."

- **Source:** `GET /auditLogs/signIns` on **beta**. v1.0 returns interactive
  sign-ins only and has no field saying whether MFA was required or satisfied;
  beta has both (`signInEventTypes`, `authenticationRequirement`). One code path,
  one endpoint. If the live check shows beta failing or v1.0 sufficing, the plan
  changes here first.
- **Window:** `hours_back` clamped to 1 to 720 (the log's retention at this
  licence is 30 days). The summary states the window it used.
- **`user`:** a sign-in name or an object id, validated as `get_user_risk` does
  (reuse `_is_sign_in_name`, `_GUID`). A bare account name returns the same
  "cannot look up" finding. The value is only ever a `$filter` value.
- **`ip_address`:** validated as an IPv4 or IPv6 literal with the standard
  library; anything else returns a "cannot look up" finding.
- **With neither `user` nor `ip_address`** the tool reads the tenant-wide window.
  That is allowed; the scan cap below bounds it.
- **Scan cap:** the tool reads at most 1,000 records (one maximum page) for the
  window and filters. The summary's numbers come from those records. If the
  platform says there are more, every number reads "at least N" and the summary
  says to narrow the window or add a filter.
- **Summary** (`summary_finding`): sign-ins read, failed, succeeded, distinct
  users, distinct addresses, distinct countries, sign-ins the platform marked
  risky, and sign-ins through a legacy client. It names the `kind` it covers and
  says the other kind was not counted. Both kinds are sign-ins by a user.
- **Zero records:** the summary's title says no sign-ins of this kind were found
  for this filter in this window, and that this shows neither that the account
  exists nor that it is unused.
- **Rows:** one per sign-in, newest first, `limit` clamped by `clamp_limit`, then
  `more_available_finding` when the scan held more than `limit`. Each row carries:
  time, user, application, resource, address, city and country, outcome with the
  platform's error code and failure reason, client application, conditional access
  result, whether the device was compliant and managed, the platform's risk level,
  and whether MFA was required and satisfied.
- **Severity:** from the platform's own risk level for the sign-in; `info` when it
  gives none. Never from counts or from the designer's idea of a bad country.
- **Permission or licence missing:** the existing `map_graph_error` path, naming
  `AuditLog.Read.All` and Entra ID P1.

### `list_directory_changes`

```
list_directory_changes(
    category: Literal["all", "roles", "applications", "users", "groups", "policy"] = "all",
    actor: str = "",
    target: str = "",
    hours_back: float = 24,
    limit: int = 25,
)
```

Docstring: "Changes made to the Entra directory itself, newest first: role
assignments, application credentials and consents, user and group changes, policy
edits, with who made each one. Filter by `category`, by `actor` (who made the
change) or by `target` (what was changed). The first finding is a summary with
counts. Not file, mail or sign-in activity."

- **Source:** `GET /auditLogs/directoryAudits`, v1.0. Its documented filter
  operators are `eq`, `ge`, `le` and `startswith`.
- **`category`:** maps to the platform's category strings (`RoleManagement`,
  `ApplicationManagement`, `UserManagement`, `GroupManagement`, `Policy`). The
  exact strings are confirmed against a live payload before the mocks are written.
- **`actor`, `target`:** a sign-in name, an object id or a display name, at most
  120 characters, passed through `odata_quote`. `actor` matches the initiating
  user's sign-in name or the initiating application's name; `target` matches a
  target resource's display name or sign-in name. Where the platform's filter
  cannot express a match, the tool filters the scanned records itself and the
  summary says the match was made on the scanned records only.
- **Window, scan cap, "at least N":** as `list_sign_ins`, with the same 1 to 720
  hour clamp.
- **Sensitive operations:** a fixed list in code of the operations that matter
  most in an intrusion: a member added to a directory role, a credential added to
  an application or service principal, consent granted to an application, a
  conditional access policy added, changed or deleted, an authentication method
  removed or reset by an administrator, a user's password reset by an
  administrator. The exact operation names come from a live payload. A row for one
  of these is `medium`; every other row is `info`.
- **Summary:** changes read, by category, failed versus succeeded, distinct
  actors, and the count of sensitive operations by name.
- **Rows:** time, operation, category, result, actor (user or application) and the
  actor's address when given, first target with its type, and up to three modified
  properties as `name: old -> new`, each value cut at 200 characters, with a count
  of the properties left out. Sensitive operations sort first, then newest first.
  The sort runs over everything scanned, before `limit` is taken, so a sensitive
  change from earlier in the window displaces newer routine rows. That is
  intended.
- **Permission missing:** names `AuditLog.Read.All`.

### `get_mfa_registration`

```
get_mfa_registration(
    scope: Literal["admins", "all"] = "admins",
    limit: int = 25,
)
```

Docstring: "MFA coverage across the tenant: how many users and how many
administrators are able to use MFA, which methods are registered, and the accounts
that are not able to (`scope`: administrators only, or all users). The first
finding is the summary with the counts."

- **The measure is "MFA capable",** the platform's own term: the account has
  registered a strong method and is allowed to use it. It is the measure the
  platform counts for the tenant, and the stricter one. "Registered" is carried
  on each row as a field, never as a tenant count: the platform's summary report
  has no such count.
- **Counts come from the platform, not from paging users:**
  `reports/authenticationMethods/usersRegisteredByFeature` once for all users and
  once for administrators (`includedUserRoles='admin'`), and
  `usersRegisteredByMethod` for the method mix. v1.0.
- **"Administrator" is the platform's definition in both places:** the report's
  `admin` role set for the counts, and the `isAdmin` field for the rows. Not the
  server's own `_CRITICAL_ROLES`. The live check confirms the two agree; if they
  do not, the summary says the rows use a different definition.
- **Summary:** users counted, MFA capable, passwordless capable, and the same
  three for administrators; then the count per registered method, with no claim
  about "SMS only" unless the counts allow it to be said exactly. It states what
  the report leaves out: Microsoft documents that it does not cover disabled
  users.
- **Rows:** accounts that are not MFA capable, from
  `reports/authenticationMethods/userRegistrationDetails` filtered server-side
  (`isMfaCapable eq false`, and `isAdmin eq true` for administrators),
  administrators first, bounded by `limit`. `scope="admins"` lists administrators
  only. Each row says whether the account is registered and which methods it has.
  A row for an administrator is `high`, for any other user `medium`.
- **The note's total** is users counted minus MFA capable, from the summary's
  report. The rows come from a different report, so when the two disagree the
  summary's counts stand and the note says so.
- **If the platform rejects a row filter,** the tool reads up to 1,000 accounts
  that are not MFA capable and filters them itself; past the cap the row list is
  marked incomplete. The counts are unaffected.
- **Permission missing:** the tool ships either way. If the live check shows the
  report needs `Reports.Read.All`, the tool returns the standard
  permission-missing finding naming it until the operator grants it; granting is
  the operator's choice. The mapping is confirmed live because the documentation
  disagrees with itself.

## Follow-ups from wave 1, included

From the list left on 2026-12-06 for the next Entra change:

1. `list_conditional_access_policies` gains `limit: int = 25` and the
   `more_available_finding` note. The summary still counts every policy.
   `scripts/report_gather.py` counts the returned rows for its
   conditional-access total today, which would stop at the page; it takes the
   total from the summary instead, with a test.
2. Docstrings: "The first finding is a summary" is false on the permission-missing
   path (roles and conditional access); the role tool's aside "(ask it "how
   many")" goes.
3. `evals/entra/tasks.yaml` gains confusers: `get_user_risk` against
   `list_risk_detections` for "show the risk detections for <user>", and each new
   tool against its nearest neighbour on another server.
4. `skills/entra/identity-risk-review/SKILL.md` names `get_user_risk` in its Tools
   and Verification lines.
5. `scripts/live_smoke_entra.py` no longer aborts when `list_risky_users` raises
   while it picks a default user, and it exercises the three new tools.
6. `get_user_risk`: an error on the by-id re-check after a by-name miss no longer
   loses the answer already found, and a 403 there no longer names a permission
   that had just worked.
7. `_present` no longer treats the string `"none"` as a condition.

**Left deferred, with the reason:** application exclusions in the "MFA for all
users" figure (needs its own decision on what counts as "all"); a group entity
kind (a `core` schema change across every server); the two cross-platform items
(scenario wording, the runtime-prefix line in the triage skill).

## Skills

- `skills/entra/identity-risk-review`: after a user is found at risk, one step
  calls `list_sign_ins` for that user.
- `skills/entra/privileged-access-review`: one step calls `get_mfa_registration`
  for administrators without MFA, and one calls `list_directory_changes` with
  `category="roles"` for recent role changes.

Both skills' descriptions stay within 60 characters. No other skill changes.

## How it is measured

By the Phase 3 process, with one adaptation: these are new tools, so there is no
"before" to rise from.

- **Arguments:** eval tasks in `evals/entra/tasks.yaml` that pin each new
  argument, at least two prompts per tool.
- **Routing:** the Entra eval and the combined eval on both deciding models,
  against neutral controls (`evals/routing_controls.py`). No worse than the
  controls.
- **Answers:** one invented scenario per tool with a trap (the right answer is in
  the summary and not on the page; for directory changes, a sensitive change
  older than the newest page). Fixed, typed lines, ten runs, both models.
  Every result goes to the operator. A line under 80% right, or over 10% wrong,
  on either model goes to the operator before merge and is not merged on the
  builder's judgement.
- **Live check:** each new tool once against the tenant, on the operator's
  go-ahead, comparing the tool's summary with the platform's own portal figure
  where one exists.

The two model steps need the local models at `http://127.0.0.1:8080/v1`. A
builder without them stops there; they are gates.

## Order of work

1. **Shape probe, on the operator's go-ahead.** One read-only call to each
   endpoint named above, printing field names and types, the category and
   operation-name strings, and status codes. No values, no names, no counts leave
   the terminal or enter the repo. The mocks are written from this.
2. The follow-ups (they do not depend on the probe).
3. `get_mfa_registration`, then `list_directory_changes`, then `list_sign_ins`:
   contract tests first, one commit each.
4. Evals, skills, smoke script, generated docs, the count in
   `evals/test_combined.py` (64 becomes 67), the Platform Integrations row in
   `CLAUDE.md`, the Entra page of the user guide, the server README's permission
   table, the changelog.
5. Measurement, live check, write-up in `evals/AGENTIC.md`, one pull request.

## Calls made by the designer (the operator can overrule any of them)

1. Three tools on the existing server; no second server.
2. Sign-ins read from beta, for the non-interactive kind and the MFA fields.
   Two kinds only, both by a user; service-principal sign-ins are left out.
3. `list_sign_ins` has no per-application filter; six arguments is the ceiling.
4. A tenant-wide sign-in read with no filter is allowed, bounded by the scan cap.
5. The scan cap is 1,000 records and numbers past it read "at least N".
6. Sign-in severity comes only from the platform's risk level.
7. The sensitive-operation list is fixed code, and its rows are `medium`.
8. `get_mfa_registration` reports "MFA capable", takes its counts from the
   platform's two summary reports and its rows from a third, and uses the
   platform's definition of an administrator.
9. An administrator who is not MFA capable is `high`; another user is `medium`.
10. The name `list_directory_changes` avoids the word "audit" on purpose.
11. Seven wave 1 follow-ups ride along; four stay deferred.
12. No new skill; two skills gain steps.
13. The answer bar for a new tool is 80% right and at most 10% wrong.
14. No new report content; an MFA tile for the CISO report is a later change.
15. Neither list tool's docstring claims its summary covers the whole window,
    because the scan cap can make that false.
16. `get_mfa_registration` ships even if it turns out to need a permission the
    app lacks; it then says which one.

## Left to the builder

- Output field names and evidence keys, within the findings schema.
- Which finding type the sign-in and change rows use, from the schema document.
- Helper layout inside `tools.py`, or a split of the file if it passes about
  1,000 lines.
- The invented data in fixtures and scenarios.
- The wording of findings, within the rules above.
