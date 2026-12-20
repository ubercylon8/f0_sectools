# Plan: Phase 3 wave 2 (Intune), summary first

**Goal.** The Intune fleet summary answers "how many devices are unencrypted, stale, or both" from the whole fleet, and the stale list comes back worst first. No new tool: Intune stays at six, the library at 69.

**Spec.** `docs/superpowers/specs/2026-12-06-phase3-tool-gaps-design.md`, wave 2. This plan departs from it in one place, by your decision today: `list_device_gaps` is not built unless the measurement below shows it is needed.

## What the probe fixed

- Graph refuses a filter on `isEncrypted`, and a filtered `$count` can be wrong. So every new count comes from one bounded read of the device list, counted in Python.
- Cap of 10,000 devices. Past it, counts read `at least N`. If the list cannot be read, the six existing counts still return and the new ones read `not read`.

## Rules (in Python, each pinned by a test)

- **Stale:** last sync more than 30 days ago, the same window `list_stale_devices` defaults to. The summary states the window.
- **Unencrypted:** `isEncrypted` is false on Windows, macOS, iOS or Android.
- **Encryption not reported:** every Linux device, counted on its own line and never as unencrypted (your decision 1).
- **Non-compliant:** `complianceState` is `noncompliant`.

## Ranking, "worst first" (my call, as you asked)

1. More gaps before fewer.
2. Among equals: unencrypted and stale first. A device with unprotected data that no longer checks in is the lost-laptop case, and it cannot be wiped or re-checked. Then unencrypted and non-compliant, then stale and non-compliant.
3. Then company-owned before personal, then longest since last sync.

## Tasks

1. **Scenario and "before" run (a gate, not code).** New scenario with invented data and four fact lines: unencrypted count, stale count, devices that are both, and the name of the worst device. The trap: the right numbers lie beyond the first page of 25. Ten runs on Inkling and Qwen4 with today's tools. A fact the models already get right is dropped from the wave.
2. **Device read and rules.** In `servers/intune-mcp/f0_intune_mcp/tools.py`: one helper that reads the list up to the cap and says whether it was cut, and one that returns a device's gaps. Tests first, including a Linux device, a cut list and a failed read.
3. **`get_compliance_summary`.** New evidence: stale, unencrypted (with the three largest operating systems), encryption not reported, each pair of gaps, all three, and devices with two or more. Docstring says it now gives these.
4. **Device rows and `list_stale_devices`.** Each device finding gains a `gaps` line. The stale list reads every stale device up to the cap, sorts by the ranking above, and its note states the true total.
5. **Callers and skills.** `scripts/report_gather.py` and its tests; a shape-only mode for `scripts/live_smoke_intune.py` (types only, no names or figures); the two Intune review skills and the CISO rollup reworded to quote the new counts; generated docs; changelog.
6. **"After" run and routing.** Same scenario, same models. Because two docstrings change, routing is run before and after on both models.
7. **Review, live check, write-up.** One fresh whole-branch review and one fix pass. Live shape check on your go-ahead. Write-up in `evals/AGENTIC.md`. Local secret scan before any push.

## Pass rule (from the spec)

- Each fact: "right" rises by at least 30 points on both models and "wrong" does not rise.
- Routing no worse after than before. Inkling's known swings are reported, not hidden.
- If the worst-device fact fails after task 4, I stop and bring you the case for `list_device_gaps`.

## Review focus

- A cut or unread list must never print as an exact count or as zero.
- Linux never appears under unencrypted, in counts or in the ranking.
- The new counts reconcile with the six existing ones when the list is complete.
- Two devices with the same name stay two devices.
- The summary now makes up to eleven requests on a 10,000-device fleet; its time is recorded.

## What needs your word

- Approval of this plan, and how to run it: I recommend inline (I build it, one fresh reviewer at the end), since it is one server and four small code tasks.
- A go-ahead for the live shape check in task 7.
- Push, pull request and merge.
