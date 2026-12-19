# f0-entra-mcp

Read-only [Model Context Protocol](https://modelcontextprotocol.io) server for
**Microsoft Entra ID**, built on `f0-sectools-core`.

## Tools (all read-only)

| Tool | Graph endpoint | Permission |
|------|----------------|------------|
| `list_risky_users` | `/identityProtection/riskyUsers` | `IdentityRiskyUser.Read.All` (P2) |
| `get_user_risk` | `/identityProtection/riskyUsers`, `/identityProtection/riskDetections`, `/users` (existence only) | `IdentityRiskyUser.Read.All` (P2); detections need `IdentityRiskEvent.Read.All`; the user read is covered by `Directory.Read.All` (already required) or `User.Read.All` (degrades to "not permitted") |
| `list_risk_detections` | `/identityProtection/riskDetections` | `IdentityRiskEvent.Read.All` (P2) |
| `list_conditional_access_policies` | `/identity/conditionalAccess/policies` | `Policy.Read.All` |
| `get_mfa_registration` | `/reports/authenticationMethods/userRegistrationDetails` (counts and accounts), `/reports/authenticationMethods/usersRegisteredByMethod` (method mix) | `AuditLog.Read.All`; if the method report is refused the summary says `not read` and the counts stand |
| `list_sign_ins` | `/beta/auditLogs/signIns` (the newest 1,000 records of the window; beta, because v1.0 has interactive sign-ins only and no MFA-requirement field), `/users` (to resolve a sign-in name to an object id) | `AuditLog.Read.All` and Entra ID P1; the user read is covered by `Directory.Read.All` (already required). If a name cannot be resolved the log is not read: its name filter is case-sensitive |
| `list_directory_changes` | `/auditLogs/directoryAudits` (the newest 1,000 records of the window), `/users` (to resolve an `actor` or `target` that is a user), `/groups` filtered to role-assignable groups (only when the result holds an "Add member to group", to raise the ones that matter) | `AuditLog.Read.All`; the user and group reads are covered by `Directory.Read.All` (already required). A user read that is refused degrades to `not permitted`; a group read that fails leaves group additions unraised and says `role_assignable_groups=not read` |
| `list_privileged_role_assignments` | `/roleManagement/directory/roleAssignments`, `/roleManagement/directory/roleEligibilitySchedules` (counts only) | `RoleManagement.Read.Directory`; the eligible count is covered by it too (already required) but needs PIM (Entra ID P2 or Governance); if the read is refused the summary says `not read` |

`list_privileged_role_assignments` leads with a summary finding (totals, distinct holders per
critical role, multi-role principals, group holders, eligible count) counted over every
assignment, then a bounded page of rows.

`list_conditional_access_policies` leads with a summary (counts by state, plus how many
enabled policies require MFA for all users and block legacy authentication); each policy row
carries `grant_controls`, `requires_mfa`, `all_users`, `excluded`, `all_apps`, `conditions`,
`client_apps` and `blocks_legacy_auth`. `enabled_mfa_all_users` counts enabled policies that
require MFA for all users on all applications with no extra condition (exclusions are not
weighed).

Every tool returns `f0_sectools_core` findings and is **permission-aware**: if a
permission/license is not present, the tool returns a posture finding naming the
missing permission instead of failing. (The Identity Protection tools need
**Entra ID P2**.) Full parameter details:
[generated tool reference](../../docs/reference/tools/entra.md).

## Configuration

Copy `.env.entra.example` to `.env.entra` and fill in the app-registration
credentials. See the example file for the required Graph permissions.

## Run

```bash
uv run f0-entra-mcp   # stdio MCP server
```

## Live validation

✅ Live-validated against a real tenant:

```bash
uv run python scripts/live_smoke_entra.py
```

Skills: `review-entra-identity-risk`, `audit-conditional-access`,
`review-privileged-access` — see the
[skills catalog](../../docs/reference/skills.md#entra).
