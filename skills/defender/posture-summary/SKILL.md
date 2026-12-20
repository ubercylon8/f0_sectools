---
name: defender-posture-summary
description: Summarize Defender security posture for leadership
version: 1.0.0
metadata:
  hermes:
    tags: [security, posture, defender, ciso, reporting]
    category: security
---

# Microsoft Defender Posture Summary

## When to Use

The user wants an overview of security posture rather than a single incident —
e.g. "how's our security posture", "give me a CISO summary", "what should we
worry about". Produces an aggregated rollup, not a raw dump.

## Tools

Base tool names (runtime may prefix — see the Defender server README):
`get_secure_score`, `list_incidents`. Read-only.

## Procedure

1. Call `get_secure_score` for the current Microsoft Secure Score (current/max
   and percentage).
2. Call `list_incidents` with `severity_min: medium` to gather open incidents.
   It already excludes resolved and redirected ones — do not filter it again by
   status.
3. Take the counts from the **summary** finding that leads the result:
   `incidents_total` and `incidents_high`, `incidents_medium`, `incidents_low`,
   `incidents_informational`. They count every open incident, whatever the
   floor. Never count the rows: they are one page at the floor you asked for.
   A count that reads `not read` is unknown; say so, do not guess it. Then
   identify the top 2–3 incidents by impact from the rows.
4. Produce a brief rollup:
   - **Posture:** Secure Score X% (and what that band implies).
   - **Open incidents:** N total — breakdown by severity.
   - **Top risks:** the 2–3 most significant, one line each.
   - **Recommended focus:** the single highest-value next step.
5. Frame for the audience. For a CISO, use risk/business language and keep it
   short; avoid tool names, IDs, and raw JSON.

## Discipline (small local models)

- One tool at a time. Report only what the tools return.
- Do not estimate or trend-extrapolate beyond what the score finding provides.
- Relay any `posture` finding (missing permission / rate-limited) plainly.

## Pitfalls

- Resist dumping every finding — leadership wants the signal, not the log.
- **Zero open incidents is a real result** — say "no unresolved incidents at or
  above medium", not "no data". If the rollup looks empty, try a lower
  `severity_min` before reporting nothing.
- A high Secure Score does not mean "no open incidents"; report both.
- Numbers must match tool output exactly; do not round misleadingly.
- Defender has no critical severity. A row marked `critical` is a high-severity
  incident with more than three alerts; the summary counts it under high, so do
  not add a separate critical count to the high one.

## Verification

Each number in the summary maps to the `get_secure_score` finding or a field of
the `list_incidents` summary finding. The "top risks" are real incidents, named from their `title`.
