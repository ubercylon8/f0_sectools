# Design: Phase 3, closing the tool gaps the skills lean on

**Status:** approved by the operator on 2026-12-06, with calls 1 to 16 standing as
written. Nothing is built. A builder read it the same day and confirmed the three
defects against the code; the answers to that builder's questions are in the text
and listed as calls 9 to 16.
**Date:** 2026-12-06
**Replaces:** the "Phase 3: rollout" section of
`docs/superpowers/specs/2026-12-05-lean-skills-and-work-split-design.md`.

## Intent and why

The pilot settled one thing and left another open.

Settled: when a skill asks for an answer the tools cannot support, the model
guesses. Asked which alerts belong to an incident, two reasoning models were right
in 0 of 40 runs; with a tool that returns the answer they were right in 40 of 40.

Open: whether shorter skill text helps. It missed its bar by one run and made no
measurable difference once the tool existed.

So Phase 3 does not rewrite the other 27 skills. It finds the other places where a
skill asks for something the tools cannot give, and fixes the tool. The operator
chose this on 2026-12-06.

## What the audit found

A read-only audit on 2026-12-06 went through all 30 skills step by step, against
the code that builds each tool's findings. It looked for steps with one right
answer that are left to the model: a join, a count, a filter, a fixed sequence.

It is one agent's reading of the code. Two rows were checked by hand and hold.
**Every row is checked again against the code before anything is built on it**
(see "How each wave runs").

| Platform | What a skill asks for | What the tools give | Tools now |
|---|---|---|---|
| Entra | "Is this user flagged risky?" and "not flagged" when absent | The 25 newest risky users; no lookup by user | 4 |
| Entra | Do the risky users have detections? | Two unrelated pages, no per-user filter | |
| Entra | Count Global Administrators; who holds several roles | A list cut at `limit`, with no total | |
| Entra | "Do we enforce MFA?" | Policy name and state only; no grant controls | |
| Intune | Encrypted and stale counts "from the summary" | The summary has neither | 6 |
| Intune | Devices that are stale, unencrypted and non-compliant | Three unrelated pages; no encryption filter | |
| Defender | Count incidents by severity | One page of 25; a total only when cut | 8 |
| Defender | The incident's MITRE techniques | On each alert finding, not on the incident | |
| LimaCharlie | Which rules detect and which only forward | Rule names only | 6 |
| LimaCharlie | Which rules fire, and which never do | Detections carry no rule name; capped at 100 | |
| ProjectAchilles | Unblocked runs of the weak techniques | No technique or outcome filter on runs | 8 |
| ProjectAchilles | Is this technique weak? | The ten weakest only; no lookup | |
| ProjectAchilles | Offline or stale agents | No last-seen | |
| Sentinel | Incident volume and the unassigned share | One page, no total | 7 |
| Sentinel | An uncovered tactic with no supporting table | No mapping from tactic to data source | |
| Sentinel | Which data-source families are absent | The top tables by size only | |
| Tenable | Scans that are stale | The 25 newest scans, so the stale ones are cut | 7 |
| Tenable | A host's vulnerabilities, by name | First asset whose name contains the string | |
| Purview | Are zero open alerts "none ever" or "all resolved"? | One state per call; two calls needed | 6 |

Skill text that points at the wrong tool (no code change needed):

- The Defender triage skill asks for "the entity it concerns" one step before
  `get_incident`, the only tool that returns it.
- The Intune device-triage skill takes a host from Defender's incident and alert
  lists, which carry none.

Cross-platform matches that rest on a name (these stay in skills; the fix is an
exact shared key in the findings):

- Defender host to Intune device: a fully qualified name against an exact match
  on the short name.
- Defender account to Entra user: a sign-in name, or an account name that is not
  one.
- An incident's technique id to ProjectAchilles: parent against sub-technique.

Three defects the audit met on the way:

- **ProjectAchilles:** a technique whose score is exactly 0 is sorted as 100
  (`float(r.get("score", 100) or 100)`), so the worst-covered technique leaves the
  "lowest-scoring" list. Checked by hand: the line is there.
- **Tenable:** a host name or IP address is matched by substring (`10.0.0.1`
  also matches `10.0.0.12`) and the first hit wins, so
  `web-01` can return `web-010`'s vulnerabilities. The finding echoes the name
  asked for, so nobody can tell.
- **Intune:** a device name goes into a Graph filter without escaping a quote.

## Goals

- For each row above: the tool returns what the skill asks for, or the skill stops
  asking.
- Each fix measured before and after on a scenario built to show the failure.
- The three defects fixed first.
- The rules for new tools written into `CONTRIBUTING.md`.

## Non-goals

- Rewriting skills in the lean format. Not supported by the pilot. The lean text
  stays on the unmerged branch `skills/lean-pilot`.
- The word cap and the "forbidden sections" test that the old Phase 3 listed.
- A rewrite of `run-validation-test`.
- Joining records across platforms in code (Critical Rule 7).
- Shorter tool descriptions, fewer servers per persona, finding ids with
  citations. Each is still a later design.
- The agent-inventory server. It has its own design and plan.

## Anti-goals

- **A tool for every row.** The library has 59 tools and the agent server adds
  four. Every tool added costs context on every turn and moves borderline routing
  tasks. A gap is closed with a field or an argument on an existing tool when the
  question is the same question; a new tool only when the question is different.
- A fix merged because it looks right. If the scenario does not show the answer
  improving, the change is not merged.
- A skill edited to hide a gap ("report what you can") when the tool could close
  it.
- A count that is right for one page and silently wrong beyond it.

## Constraints

- The nine Critical Rules. About eight tools a server; flat arguments; short
  closed enums; bounded output.
- Any change to a tool description, argument or docstring: the server's eval and
  the combined eval on Inkling and Qwen4, judged against neutral controls
  (`evals/routing_controls.py`), not against a single before-and-after pass.
- Any tool or skill change: `uv run python scripts/gen_docs.py`, committed.
- Scenario data is invented.
- A live call needs the operator's go-ahead each time. Every new field or
  argument rests on a platform payload, and the mocks encode a guess until the
  live test.
- Commit locally; push when the operator says so. One pull request per wave.

## Approaches

**A. Close the gaps, one platform at a time. (Picked by the operator.)**
Each platform is one wave and one pull request. Evidence comes with each.

**B. Rewrite 27 skills in the lean format.** The original Phase 3. The pilot gives
no evidence for it on the two models that decide.

**C. A, plus a larger lean re-test** with the allowed-answer lists frozen
beforehand. Worth doing only if token cost or 9B-class models matter. Left out;
it can be added later without redoing anything here.

## How each wave runs

1. **Check the rows.** Read the tool code for each row of this platform. Drop a
   row the code does not bear out; say so in the wave's write-up.
2. **Build the scenario that fails.** A rich scenario for the skill, with the
   trap in it: the right answer lies beyond the first page, or needs the missing
   field. The scenario asks for the fact on a fixed line the scorer can read.
3. **Measure before.** Both deciding models, ten runs. If the models already get
   it right, the row is not a gap for them: record that and drop the fix.
4. **Fix the tool,** contract tests first. Extend before adding. Update the
   tool's other callers in the same change: `scripts/report_gather.py` and its
   tests, and the platform's live smoke script.
5. **Edit the skill** as little as needed to use the fix. The skill may be a
   cross-platform one: the "not flagged" instruction is in
   `skills/cross-platform/triage-incident-cross-platform/SKILL.md`.
6. **Measure after,** same scenario, same models.
7. **Routing,** when a description, argument or tool changed: the server's eval
   and the combined eval against neutral controls.
8. **Live check** of the new field or argument, on the operator's go-ahead.
9. **Write up** in `evals/AGENTIC.md`; changelog entry; pull request.

Steps 3, 6 and 7 need the two local models (`http://127.0.0.1:8080/v1`) and step
8 needs the tenant. A builder without them stops at those steps; whoever runs the
plan from the operator's machine does them. They are gates, not builder tasks.

### Leading summary findings

Several fixes put a summary finding in front of a list. The rule for all of them:

- It is marked the way the "showing M of N" note already is: type `posture`,
  severity `info`, entity kind `tenant`. One helper in `core` builds it and one
  tells a caller whether a finding is a summary or a note.
- It does not count against `limit`.
- Its numbers come from the full result or the platform's own count, never from
  the page. Where the platform cannot give a total, the finding says "at least N".
- It says what it did not count (see the Entra wave).
- `scripts/report_gather.py` treats each list element as a report row today. It
  drops summary and note findings from the rows, or uses them for the headline
  numbers; never a row.
- The answer eval counts a tool result's findings as a number the model may
  quote. It counts rows without summary and note findings.

### The pass rule

For each fixed line in the scenario, on both deciding models:

- the "right" rate rises by at least 30 points, and the "wrong" rate does not
  rise; and
- routing with the change is no worse than with the neutral controls.

Both numbers go to the operator whatever they are. A fix that fails the first
half is not merged. A fix that passes the first half and fails the second goes to
the operator with the tasks that moved.

### One change to the measuring instrument first

The answer eval reads two fixed lines today, `ALERTS:` and `HOSTS:`, each a set
of ids. Scenarios already declare which lines they expect. Phase 3 needs lines of
other kinds: a number (`UNENCRYPTED: 12`), a yes or no (`RISKY: no`), a set of
names. The instrument gains scenario-declared lines with a type (`set`, `number`,
`choice`) and the wording of the request. The scoring stays right, declined or
wrong; declined is the literal `unknown`, as today.

The existing `attribution:` key, its two lines and their request wording do not
change, so the published Defender results stay comparable. Typed lines are a new
key beside it.

## The waves, in order

Order is value over cost: how wrong the answer is today, how often the skill is
used, how small the fix is.

**Wave 0. Defects and the instrument.** The three defects above, each with a
test that fails first. The typed fact lines and the summary-finding helper. The
two skill-text fixes. No routing run is owed unless a description changes.

The Tenable fix, in full (nothing is left for wave 7):
- Match in this order, ignoring case: the whole host name, IP address or asset
  id; then the short name (the part before the first dot) on either side; then a
  substring, only when exactly one asset contains it.
- Several assets fit: one finding that lists up to five candidates and asks for
  an exact name. No vulnerabilities are returned for a guess.
- The findings name the asset that was matched, not the string that was asked
  for.

**Wave 1. Entra** (4 tools, room for more).

`get_user_risk(user)`, a new tool. `user` is a sign-in name or an object id.
It gives one of four answers, and the skill reports them as different things:
- **At risk:** the level, the state, and the user's active detections.
- **No active risk:** the user has a record that was remediated or dismissed, or
  has none. The finding says which.
- **Not found:** no such user. This needs a read of the user; if the application
  may not read users, the finding says "no risk record; could not confirm the
  user exists".
- **Cannot look up:** the input is a bare account name, not a sign-in name or an
  id. The finding asks for one. It never says "not flagged".

`list_privileged_role_assignments` leads with a summary finding:
- assignments in total; holders of each role the tool already treats as critical;
  principals holding more than one critical role;
- a group holding a role is one holder, marked as a group; its members are not
  counted, and the finding says so;
- these are active assignments. The tool also tries to read eligible ones. If it
  may not, the summary says "eligible assignments not read" and names the
  permission; it never presents the active count as the whole.

`list_conditional_access_policies` adds evidence to each policy and leads with
counts by state:
- facts, as flat evidence: the grant controls; whether it covers all users; how
  many users, groups and roles it excludes; the client application types;
- two flags the tool computes, each with one rule: `requires_mfa` (a grant
  control of MFA or an authentication strength) and `blocks_legacy_auth` (a block
  control on the legacy client types);
- "do we enforce MFA?" stays judgement, in the skill. What is graded is a count:
  enabled policies that require MFA and cover all users.

**Wave 2. Intune** (6 tools).
- `get_compliance_summary` gains unencrypted and stale counts, taken from the
  server's own counts, not from a page. The two skills that promise them become
  true.
- New tool `list_device_gaps(limit)`: devices with two or more of non-compliant,
  unencrypted, stale, worst first, with the total.

**Wave 3. Defender** (8 tools, at the cap; nothing is added).
- `list_incidents` leads with a summary finding: open incidents in total and by
  severity, from the server's count.
- `get_incident` adds the incident's distinct techniques as evidence beside
  `hosts` and `accounts`.
- Hosts and accounts gain an exact key where Graph provides one (device id; the
  sign-in name, marked when only an account name was available).

**Wave 4. LimaCharlie** (6 tools).
- New tool `get_rule_coverage(hours_back)`: each rule, whether it detects or only
  forwards, and how many detections it produced in the window, with the rules
  that never fired listed.
- `list_detections` adds the source rule's name as evidence.

**Wave 5. Sentinel** (7 tools).
- `list_sentinel_incidents` leads with a summary finding: total, by severity, by
  status, unassigned.
- `list_data_sources` leads with one finding per family: present or absent, and
  its size.
- `get_detection_coverage` marks each uncovered tactic with whether a data-source
  family that could support it is present, from a small fixed map.

**Wave 6. ProjectAchilles** (8 tools, at the cap; nothing is added).
- `get_weak_techniques` takes `technique` (a lookup) and `min_executions`.
- `list_test_executions` takes `technique` and `outcome`.
- `list_agents` adds last-seen as evidence and takes a closed `status` enum.

**Wave 7. Tenable** (7 tools).
- `list_scans` takes `stale_days` and returns each scan's age, with counts of
  failed, disabled and stale scans in a leading summary finding.
- (The host match is fixed whole in wave 0.)

**Wave 8. Purview** (6 tools).
- `get_dlp_summary` adds the resolved count, so one call tells "none ever" from
  "all resolved".

**Closing.** `CONTRIBUTING.md` gets the rules for new tools (below). `CLAUDE.md`
states the split by who does the work. The user guide's skill pages are checked
against what the tools now return.

Tools added if every wave passes: three (`get_user_risk`, `list_device_gaps`,
`get_rule_coverage`). The rest are fields, arguments and leading summary
findings.

## Rules for new tools, as they will read in `CONTRIBUTING.md`

Carried over from the earlier design, with two changes from the pilot.

- If it has one right answer, it is code. If it is judgement, it is a skill.
- A match the model would make by name across two results is a gap. Close it with
  a tool, or an exact shared key, inside one platform.
- **Extend before adding.** A field, an argument or a leading summary finding
  first; a new tool when the question is a different question. *(New.)*
- About eight tools a server.
- Tool schemas keep the small-model floor.
- Every new tool comes with eval tasks that pin its arguments.
- **Routing is judged against neutral controls,** on two models. *(Changed: the
  old rule, "no tool loses more than one run", could not tell a new tool from a
  neutral one.)*
- **A bounded list says its total,** and a count never comes from a page.
  *(New.)*
- Cross-platform work stays in skills, one call per platform.
- The model's surface is MCP.

## Calls made by the designer (the operator can overrule any of them)

1. The order of the waves.
2. The three defects are fixed in wave 0, before any gap.
3. "Extend before adding", which keeps the additions to three tools.
4. The pass rule: 30 points on the fixed line, and routing no worse than neutral
   controls.
5. A row the models already get right is dropped, not fixed.
6. The old Phase 3's word cap, section test and `run-validation-test` rewrite are
   dropped with the lean rollout.
7. Each wave is its own pull request, and stops for the operator's word before it
   is pushed.
8. Wave 0 and wave 1 get the first plan together, so the pattern is proved once
   before the other seven follow it.

Made in answer to the builder's questions:

9. A summary finding is marked like the existing note, does not count against
   `limit`, and is kept out of report rows and out of the eval's row count.
10. `get_user_risk` takes a sign-in name or an object id and has four answers. A
    bare account name gets "cannot look up", never "not flagged".
11. Role holders are counted from active assignments, with groups as one holder.
    Eligible assignments are tried, and reported as "not read" when the
    application lacks the permission. **Granting that permission is the
    operator's choice; nothing here assumes it.**
12. Conditional access: the tool computes two flags and gives the facts. Whether
    MFA is "enforced" stays in the skill.
13. The Tenable match is fixed whole in wave 0: exact, then short name, then a
    unique substring; several candidates give a question, not a guess.
14. The old `attribution:` lines are left as they are; typed lines are a new key.
15. Measuring and live checks are gates run from the operator's machine, not
    builder tasks.
16. Reading whether a user exists is tried and degrades. No new permission is
    assumed for it either.

## Left to the builder

- Each new field's source in the platform payload, from the vendor's
  documentation and then the live check.
- The names of new evidence keys and the wording of summary findings.
- The fixed map from tactic to data-source family.
- The scenarios' contents.
- How the typed fact lines are declared in a scenario file.
