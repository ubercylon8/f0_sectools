# Phase 3 wave 3 (Defender) Implementation Plan

> **For agentic workers:** executed inline (superpowers:executing-plans). The operator's instruction of 2026-12-20: do the whole wave without stopping, use best judgment and best practice at decision points, merge every pull request when CI is green.

**Goal:** close the three Defender rows of the Phase 3 audit: incident counts by severity, the incident's techniques, and exact keys for its hosts and accounts.

**Spec:** `docs/superpowers/specs/2026-12-06-phase3-tool-gaps-design.md` (wave 3, "How each wave runs", "Leading summary findings", "The pass rule").

**Architecture:** no new tool (Defender stays at nine). `list_incidents` leads with a summary built from the server's own `$count`, one small request per severity. `get_incident` gains `techniques` (every alert, not only the 25 shown), `host_ids` and marked accounts. Graph fields: `deviceEvidence.mdeDeviceId` (the id `isolate_host` takes), `deviceEvidence.hostName`, `userAccount.azureAdUserId` (an id `get_user_risk` accepts).

## Rows checked against the code (2026-12-20)

- Count incidents by severity: `list_incidents` returns a page and a "Showing M of N" note for the filter; nothing by severity. Holds.
- The incident's techniques: references on each alert finding only, and `get_incident` shows at most 25 alerts. Holds.
- Exact keys: `hosts` is `deviceDnsName` only (a host with only `hostName` is dropped); `accounts` gives `accountName` unmarked when there is no sign-in name. Holds. The Intune side of the host match needs a lookup by id that Intune lacks; out of scope, named in the write-up.

## Global constraints

- Flat arguments unchanged; no new tool; evidence keys never built from platform data.
- A summary uses `summary_finding` (part=summary), does not count against `limit`, takes numbers from the server's count, and reads `not read` when a count cannot be had; never a page count, never zero for a failure.
- No tenant figure, name or id in repo text; scenario data invented.
- Docstrings, skills, `evals/*/tasks.yaml` and scenarios do not change while a measurement runs.

## Tasks

1. **Scenarios and "before" run (gate).** Invented payload `evals/scenarios/payloads/defender-wave3.json`; a fake Graph that applies the tools' filters; two before/after pairs. `defender-incident-counts` (skill `defender/posture-summary`): `OPEN_TOTAL`, `OPEN_HIGH`. `defender-incident-keys` (skill `defender/triage-incident`): `TECHNIQUES` (two only on alerts beyond the 25 shown), `DEVICE_IDS`, `ACCOUNT_IDS` (one account has no sign-in name). Ten runs, Inkling and Qwen4. A fact both models get right in 8 of 10 runs is dropped.
2. **`list_incidents` summary,** tests first: total and high / medium / low / informational for the state asked (every severity, whatever `severity_min`), other severities derived, `not read` per failed count, a note that Graph has no critical severity.
3. **`get_incident` keys,** tests first: `techniques` (first-seen order, cap 15, "+N more", also as mitre references), `host_ids` ("name: id" pairs), host name from `deviceDnsName` or `hostName`, accounts marked when there is no sign-in name (with the object id when Graph gives one).
4. **Callers and text.** `scripts/live_smoke_defender.py --shape` for the two tools; report rows unaffected (test); skills `defender/posture-summary`, `defender/triage-incident`, `cross-platform/triage-incident-cross-platform`; two docstrings; routing tasks; generated docs; changelog. Skills and docstrings only after the "before" run ends.
5. **"After" run, regression runs and routing.** Both pairs after; `defender-triage-incident-rich` and `triage-incident-cross-platform-rich` as regression checks; one routing pass each model against the 2026-12-20 Intune-wave pass.
6. **Review, write-up, merge.** One fresh whole-branch review, one fix pass, write-up in `evals/AGENTIC.md`, local secret scan, PR, merge on green. The live shape check waits for the operator's go-ahead.

## Review focus

- A count request that fails or returns no count reads `not read`, never zero, and the rows still return.
- The summary's numbers never come from the page, whatever `severity_min` and `limit` are.
- Techniques come from every alert of the incident, not the 25 shown.
- An account with no sign-in name is never presented as one.
- Nothing in a new evidence key comes from platform data; a host or account value cannot break the "name: id" form a model reads.
