<!-- GENERATED FILE - do not edit. Regenerate with: uv run python scripts/gen_docs.py -->

# `f0-entra` tool reference

Module `f0_entra_mcp.server` · **8 tools** (all read-only) · [server README](../../../servers/entra-mcp/README.md)

## `list_risky_users`

List Entra ID Protection risky users, newest first (requires Entra ID P2).

Defaults to state="active" — only users still at risk. Use state="all" to
include dismissed/remediated/confirmed-safe users, which Entra retains
indefinitely and which are usually already handled.

| Parameter | Type | Default |
|---|---|---|
| `limit` | `integer` | `25` |
| `state` | `"active"` \| `"all"` | `"active"` |

Used by skills: [`triage-incident-cross-platform`](../../../skills/cross-platform/triage-incident-cross-platform/SKILL.md), [`review-entra-identity-risk`](../../../skills/entra/identity-risk-review/SKILL.md)

## `get_user_risk`

Risk for ONE user: at risk or not, with their active detections. `user` is a sign-in name (name@domain) or an object id. Use for "is this user risky"; use list_risky_users for "who is risky".

| Parameter | Type | Default |
|---|---|---|
| `user` | `string` | *(required)* |

Used by skills: [`triage-incident-cross-platform`](../../../skills/cross-platform/triage-incident-cross-platform/SKILL.md), [`triage-defender-incident`](../../../skills/defender/triage-incident/SKILL.md), [`review-entra-identity-risk`](../../../skills/entra/identity-risk-review/SKILL.md)

## `list_risk_detections`

List Entra ID Protection risk detections, newest first (requires Entra ID P2).

Defaults to state="active" — only detections still at risk. Use state="all"
to include dismissed/remediated/confirmed-safe detections, which are usually
already handled.

| Parameter | Type | Default |
|---|---|---|
| `limit` | `integer` | `25` |
| `state` | `"active"` \| `"all"` | `"active"` |

Used by skills: [`triage-incident-cross-platform`](../../../skills/cross-platform/triage-incident-cross-platform/SKILL.md), [`review-entra-identity-risk`](../../../skills/entra/identity-risk-review/SKILL.md)

## `list_conditional_access_policies`

List Conditional Access policies, flagging disabled and report-only ones.

The first finding is a summary with counts by state and the number of enabled policies
that require MFA for all users and that block legacy authentication; each policy carries
its grant controls and scope. Returns one bounded page.

| Parameter | Type | Default |
|---|---|---|
| `limit` | `integer` | `25` |

Used by skills: [`audit-conditional-access`](../../../skills/entra/conditional-access-audit/SKILL.md)

## `list_privileged_role_assignments`

List directory role assignments, highlighting critical privileged roles.

Critical roles first; returns one bounded page with a "more available" note.
The first finding is a summary with the counts from every assignment.

| Parameter | Type | Default |
|---|---|---|
| `limit` | `integer` | `25` |

Used by skills: [`review-privileged-access`](../../../skills/entra/privileged-access-review/SKILL.md)

## `get_mfa_registration`

MFA coverage across the tenant: how many users and how many administrators are able to use MFA, which methods are registered, and the accounts that are not able to (`scope`: administrators only, or all users). The first finding is the summary with the counts.

| Parameter | Type | Default |
|---|---|---|
| `scope` | `"admins"` \| `"all"` | `"admins"` |
| `limit` | `integer` | `25` |

Used by skills: [`review-privileged-access`](../../../skills/entra/privileged-access-review/SKILL.md)

## `list_directory_changes`

Changes made to the Entra directory itself, newest first: role assignments, application credentials and consents, user and group changes, policy edits, with who made each one. Filter by `category`, by `actor` (who made the change) or by `target` (what was changed). The first finding is a summary with counts. Not file, mail or sign-in activity.

| Parameter | Type | Default |
|---|---|---|
| `category` | `"all"` \| `"roles"` \| `"applications"` \| `"users"` \| `"groups"` \| `"policy"` | `"all"` |
| `actor` | `string` | `""` |
| `target` | `string` | `""` |
| `hours_back` | `number` | `24` |
| `limit` | `integer` | `25` |

Used by skills: [`review-privileged-access`](../../../skills/entra/privileged-access-review/SKILL.md)

## `list_sign_ins`

Entra sign-in log, newest first: who signed in, from which address and country, to which application, and whether it succeeded. Filter by `user` (sign-in name or object id) or `ip_address`. The first finding is a summary with counts. Use for one account's or one address's sign-in history; use list_risk_detections for what Identity Protection flagged. Cloud sign-ins only: for logons on a device, use the Defender hunt tool.

| Parameter | Type | Default |
|---|---|---|
| `user` | `string` | `""` |
| `ip_address` | `string` | `""` |
| `outcome` | `"all"` \| `"failed"` \| `"succeeded"` | `"all"` |
| `kind` | `"interactive"` \| `"non_interactive"` | `"interactive"` |
| `hours_back` | `number` | `24` |
| `limit` | `integer` | `25` |

Used by skills: [`review-entra-identity-risk`](../../../skills/entra/identity-risk-review/SKILL.md)
