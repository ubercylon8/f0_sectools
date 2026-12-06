---
name: review-privileged-access
description: Review Entra privileged directory role assignments
version: 1.0.0
metadata:
  hermes:
    tags: [security, identity, entra, privileged-access, hardening]
    category: security
---

# Review Entra Privileged Access

## When to Use

The user wants to review who holds privileged directory roles — e.g. "who are
our Global Admins", "review privileged access", "is admin access sprawled". Uses
the **f0_sectools Entra** MCP server (read-only).

## Tools

Base tool name (runtime may prefix — see the Entra server README):
`list_privileged_role_assignments`. Read-only. Findings are sorted with the most
critical roles first.

## Procedure

1. Call `list_privileged_role_assignments`. The first finding is a summary of
   every **active** assignment; the findings after it are a page of rows, each
   naming a role assigned to a principal. **High** severity marks the most
   critical roles (Global Administrator, Privileged Role Administrator, Security
   Administrator, …).
2. Take the counts from the summary, never by counting rows (the rows are a
   page): Global Administrators from `holders_global_administrator`. A high
   count of standing Global Admins is a classic exposure. A group holder counts
   once and its members are not counted — say so when `group_holders` is not 0.
3. Principals holding **multiple** critical roles (e.g. Global Admin *and*
   Security Admin): `multi_role_principals`.
4. Summarize: the total from `assignments_total` (active assignments), the
   critical-role holders, and any concentration of privilege. Report
   `eligible_assignments` too (all roles, not only the critical ones); when it
   is `not read`, say eligible assignments were not read (and give the reason
   the finding names), never that there are none.
5. Recommend: move standing access to **PIM eligibility** (just-in-time), reduce
   the number of permanent Global Admins, and confirm break-glass accounts are
   accounted for. (Recommend; you cannot change assignments.)

## Discipline (small local models)

- One tool call; report the summary's counts and only the assignments returned.
- Lead with the critical (high-severity) roles; don't bury them under routine
  ones.
- Relay any `posture` finding (permission missing / rate-limited) plainly.

## Pitfalls

- Some privileged assignments are legitimate; recommend PIM, not blanket
  removal.
- Expect 1–2 break-glass (emergency) accounts — flag for confirmation, not as a
  problem.
- A large tenant may have many assignments; the rows are a capped,
  critical-first page, so a count never comes from them.

## Verification

Every named role/holder traces to a `list_privileged_role_assignments` finding;
the "Global Admin count" is the summary's `holders_global_administrator`, not a
count of rows.
