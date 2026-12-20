---
name: audit-conditional-access
description: Audit Entra conditional access policies for gaps
version: 1.0.0
metadata:
  hermes:
    tags: [security, identity, entra, conditional-access, hardening]
    category: security
---

# Audit Entra Conditional Access

## When to Use

The user wants to review Conditional Access (CA) configuration — e.g. "audit our
conditional access", "are any CA policies disabled", "do we enforce MFA". Uses
the **f0_sectools Entra** MCP server (read-only).

## Tools

Base tool name (runtime may prefix — see the Entra server README):
`list_conditional_access_policies`. Read-only.

## Procedure

1. Call `list_conditional_access_policies`. The first finding is a summary;
   each policy finding after it carries its **state**: `enabled`, `disabled`, or
   report-only (`enabledForReportingButNotEnforced`).
2. Read the counts by state from the summary: enforced (enabled) vs **disabled**
   (`misconfig`, severity medium) vs **report-only** (not enforcing, severity
   low), plus `enabled_mfa_all_users` and `enabled_blocking_legacy_auth`.
3. For any claim about what a policy does, read that policy's `grant_controls`,
   `requires_mfa`, `all_users`, `excluded`, `all_apps` (all applications),
   `conditions` (what narrows it: risk, locations, ...), `client_apps` and
   `blocks_legacy_auth` — a policy's name is not evidence of what it does. A
   report-only or disabled policy enforces nothing. Highlight a **disabled**
   policy that looks security-relevant, or a key control stuck in report-only.
4. Summarize: how many policies, how many actually enforced, the MFA and
   legacy-auth counts with the exclusions, and the specific ones worth
   attention. Whether MFA is enforced well enough is the analyst's judgement:
   state the count and the exclusions, do not declare coverage complete.
5. Recommend: enable/enforce a disabled-but-important policy, or confirm a
   disabled one is intentionally retired.

## Discipline (small local models)

- One tool call; report only the policies returned. Disabled and report-only
  policies are listed first; when a note says more exist, the counts are the
  summary's and the rest need a larger `limit`.
- Don't assume intent — flag disabled/report-only policies for **review**,
  don't declare them wrong.
- Relay any `posture` finding (permission missing / rate-limited) plainly.

## Pitfalls

- Report-only is often intentional (a policy under evaluation) — note it,
  don't alarm.
- A disabled policy may be deliberately retired; recommend confirmation.
- Policy names are the operator's; quote them exactly from the findings.

## Verification

Each flagged policy and its state comes from a
`list_conditional_access_policies` finding, and each claim about what it does
comes from that policy's own fields, not its name.
