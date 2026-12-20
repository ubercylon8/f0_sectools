---
name: intune-coverage-gap-review
description: Find Intune device coverage and compliance gaps
version: 1.0.0
metadata:
  hermes:
    tags: [security, intune, compliance, gaps, endpoint, security-engineering]
    category: security
---

# Intune Coverage Gap Review

## When to Use

The user wants the **at-risk device list and what to fix** — e.g. "which devices
are non-compliant", "show me stale or unencrypted devices", "where are our device
coverage gaps", "which endpoints should we remediate first". Uses the
**f0_sectools Intune** MCP server (read-only).

## Tools

Base tool names (runtime may prefix — see the Intune server README):
`get_compliance_summary`, `list_stale_devices`, `list_managed_devices`.
Read-only.

## Procedure

1. Call `get_compliance_summary` to scope the fleet (`devices_total` is the
   fleet size). Every count comes from here: `devices_noncompliant`,
   `devices_unknown`, `devices_unencrypted`, `devices_stale`, and the overlaps
   (`stale_and_unencrypted`, `all_three_gaps`, `devices_with_two_or_more_gaps`;
   each pair includes the devices that have all three).
2. Call `list_stale_devices` (`days: 30`) for devices that have stopped syncing —
   a coverage-drift / possibly-abandoned signal. Rows come **worst first**, so
   the first row is the device to remediate first (of the stale devices read: if
   its note says more were not read, say so).
3. Call `list_managed_devices` with `compliance: noncompliant` for the
   non-compliant list.
4. Read each device's `gaps` line (`unencrypted`, `stale`, `noncompliant`) for
   what is wrong with it. `encrypted: not reported` (Linux) is not unencrypted.
5. Produce a prioritized remediation list, worst first: stale + unencrypted +
   noncompliant devices lead; for each, name the device and the specific gap
   (not synced since <date> / not encrypted / failing compliance).

## Discipline (small local models)

- One tool at a time; report only the devices the tools return.
- Lead with the highest-risk devices (stale AND unencrypted); don't bury them.
- Relay any `posture` finding (permission / license / throttle) plainly.

## Pitfalls

- `list_stale_devices` returns one page (`limit`), worst first; when there are
  more, its note states how many stale devices there are in all. **Never count
  rows to get a total** — take counts from `get_compliance_summary`.
- A count that reads `at least N` or `not read` is not a total: say it that way.
- If `device_list_matches_compliance_counts` is `no`, the gap counts cover
  `devices_in_list` devices, not `devices_total`: report both and say they differ.
- `unknown` compliance is not the same as noncompliant — call it out
  separately.
- Recommend fixes grounded in the findings; don't invent devices or policies.

## Verification

Each flagged device maps to a `list_stale_devices` or `list_managed_devices`
finding and its `gaps` line. Every count is a `get_compliance_summary` value.
