---
name: review-entra-identity-risk
description: Review Entra ID Protection risky users and detections
version: 1.0.0
metadata:
  hermes:
    tags: [security, identity, entra, risk, identity-protection]
    category: security
---

# Review Entra ID Protection Risk

## When to Use

The user wants to review identity risk in Entra ID — e.g. "who's risky right
now", "any impossible-travel sign-ins", "review our identity risk". Uses the
**f0_sectools Entra** MCP server (read-only). Requires Entra ID **P2**.

## Tools

Base tool names (runtime may prefix — see the Entra server README):
`list_risky_users`, `list_risk_detections`, `get_user_risk`, `list_sign_ins`.
Read-only.

## Procedure

1. Call `list_risky_users`. It returns **only users still at risk, newest
   first** — Entra keeps dismissed and remediated users in this collection
   indefinitely, and they are already handled. Pass `state: "all"` only when the
   operator explicitly asks for risk history. Note each user's **risk level**;
   **prioritize `medium` and `high`** — `info`/`low` are usually background noise
   in a large tenant.
2. Call `list_risk_detections`. Note the **detection type** (e.g.
   `unlikelyTravel` = impossible travel, `unfamiliarFeatures`) and which user it
   maps to.
3. Correlate: do the elevated-risk users have active detections explaining the
   risk? For one user's detections call `get_user_risk`; a user missing from
   `list_risk_detections` proves nothing (it shows only the newest page).
4. For a user found at `medium` or `high` risk, call `list_sign_ins` with that
   `user`. **Read the summary first**: `failed`, `distinct_countries`, `risky`
   and `legacy_client` are counts over every sign-in read; the rows after it are
   only the newest page, so never count them. It covers interactive sign-ins
   unless you pass `kind`; say the other kind was not counted. `failed` includes
   interrupted prompts such as an MFA challenge: `failed_codes` gives the
   commonest error codes. When `scan_complete` is `no`, every count is a
   minimum — say "at least". "No sign-ins found" does not show the account is
   unused.
5. Summarize: the top risky users (by level), the notable detections, what the
   sign-ins show, and what they suggest.
6. Recommend next steps — e.g. risk-based Conditional Access, a password reset
   for a confirmed-compromised account, or investigating an impossible-travel
   detection. (You cannot take these actions; recommend them.)

## Discipline (small local models)

- One tool at a time. Report only users/detections the tools return.
- Don't enumerate hundreds of `info` users — summarize counts, name the
  `medium`/`high` ones.
- If a tool returns a `posture` finding (P2 / permission missing, or
  rate-limited), relay it and stop. The Identity Protection endpoints throttle
  aggressively — do not retry in a loop.

## Pitfalls

- Large tenants can have hundreds of risky users; the signal is in the elevated
  levels, not the count.
- `unlikelyTravel` and `unfamiliarFeatures` are common but worth confirming —
  flag, don't conclude compromise.
- These endpoints require Entra ID P2; without it the tool says so.

## Verification

Every named user and detection traces to a `list_risky_users`,
`list_risk_detections` or `get_user_risk` finding. Counts match the tool output;
a sign-in count is the `list_sign_ins` summary's, not a count of rows.
