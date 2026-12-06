# Design: lean skills and a split by who does the work

**Date:** 2026-12-05
**Status:** Draft, awaiting the operator's approval
**Scope:** One implementation plan covering Phase 1 (the measuring instrument) and
Phase 2 (a three-skill pilot). Phase 3 (rolling out to the other 27 skills) gets its
own plan, written with the pilot numbers in hand.

## Intent and why

The skills in `skills/` were written in mid-2026 for models that do not reason
before they answer: numbered step lists plus reminders about behaviour ("one tool at
a time", "never invent"). The operator now runs reasoning models locally
(Inkling 2, Qwen4) and expects to add more tools and servers. Two things follow.

1. A reasoning model can work out the order of calls for itself. What it cannot
   work out is what this platform's values mean and what a good answer contains.
   The skills spend most of their words on the first and too few on the second.
2. A reminder in prose does not stop invented facts. A note from 2026-11-29 records
   one incident triaged by eight models through these skills, giving six different
   stories with invented facts, while tool selection scored 87–100%. (Recorded
   then; not re-checked for this design.)

So the work is split by who does it best: code does anything with one right
answer, the skill carries judgement and the shape of the answer, and a check in
code measures whether the answer stays inside what the tools returned.

## What was measured on 2026-12-05

| What | Value |
|---|---|
| Skills | 30 files, 86 KB in all; median about 340 words (about 600 tokens); largest 945 words (`projectachilles/run-validation-test`) |
| Tool definitions | 58 tools, 43 KB, about 10,700 tokens, sent on every turn when all nine servers are wired |
| Tool descriptions | median 32 words, longest 192 (`query_telemetry`) |
| Repeated text | 19 skills carry the same "Discipline (small local models)" section; 23 carry a "Tools" section restating tool names and runtime prefixes |
| Multi-step eval | last run 2026-07-12; 3 skills in the table, 4 scenario files; injects only the `## Procedure` section; scores tools called and keywords in the answer; no check for invented facts; no reasoning model in the matrix |

Size is not the problem: one skill is a small share of a 512K window and the tool
definitions cost seven times the largest skill. The problem is the kind of content,
and the fact that nothing measures the written answer.

One observation supports the direction. In `f0_posture`, Inkling-2-Mini given long
instructions spent its answer budget re-checking them and one note in three was cut
short. With a few lines of instruction, a check in code, and reasoning effort
"medium", seven notes of seven were complete.

A count made for this design gives a hint about the kind of failure. The eight
model-written reports of that one incident (local, gitignored, never copied here)
were compared by kind of identifier. Of 16 distinct IP addresses, 14 appear in only
one report; of 12 host-like names, 11; of 64 numbers of three digits or more, 55.
This is not proof of invention, because the models may have made different calls
and seen different data. It does show that names and numbers are where the reports
disagree, which is the kind of claim the Phase 1 check can see.

That the current skills hold reasoning models back in this repository is a
hypothesis. Phase 1 exists to test it.

## Decisions the operator made

- Approach B below: split by who does the work.
- Raise the floor for **skills** to reasoning models (Inkling 2, Qwen4 class).
  Tool schemas keep today's small-model floor: flat arguments, short closed enums,
  at most about eight tools per server.

Proposed here and not disputed: MCP stays the surface the model calls. A CLI is
only ever a second thin wrapper for scripts and operators, never for the model
(a model with a shell can read `.env` files and can drive `confirm_action.py`).

## Goals

- A way to measure, per skill and per model, whether the final answer contains
  names or numbers the tools did not return.
- Evidence, on at least two reasoning models, of whether a lean skill does better,
  the same, or worse than today's skill.
- One worked example of a fixed step sequence moved from a skill into a tool.
- Rules for what goes in a tool and what goes in a skill, so that new tools and
  servers follow the split from the start.

## Non-goals

- Rewriting the other 27 skills (Phase 3, own plan).
- Shortening tool descriptions. They were tuned by eval for routing; revisit only
  after routing has been measured on the reasoning models.
- Loading fewer servers per persona. It is runtime-specific wiring and may be
  unnecessary on the new models; own design if the Phase 1 numbers call for it.
- A finding id and citations in answers. It would change the findings schema for
  58 tools. Considered only if the pilot shows the simpler check is not enough.
- Any change to gating, redaction, the findings schema, or the text of the
  gated-write skill `run-validation-test`.
- Joining records across platforms in code. One server holds one platform's
  credentials (Critical Rule 7), so cross-platform work stays in a skill.

## Anti-goals

- Skills that are shorter but give answers with more invented facts.
- A second set of skills for older models (breaks Critical Rule 9).
- Giving the model a shell in order to save tokens.
- Trusting a green result from a single model, or from a check nobody audited.
- Copying anything from the gitignored `reports/` folder into the repository.

## Constraints

- The Critical Rules in `CLAUDE.md`, all nine.
- Scenario data is invented. No tenant data, names, or ids.
- Evals with a real model never run in CI. Their harness logic is tested offline.
- A call against a live platform needs the operator's explicit go-ahead each time.
- Any change to a tool, its docstring, or a skill needs
  `uv run python scripts/gen_docs.py` rerun and committed.
- Any change to a tool description needs the whole server's eval and the combined
  registry eval rerun on at least two models, both before and after.
- Commit locally; push only when the operator says so.

## A correction to what was said in the conversation

The proposal said answers would "cite finding ids, and a `core/` checker verifies
them". In this repository that cannot be enforced while the model is answering:
Hermes, opencode, pi, LM Studio and Claude Code own the conversation loop, and the
servers only see tool calls. A check on the final answer can run in two places:
in the eval, and in flows where our code owns the loop (`scripts/gen_report.py`,
`f0_posture`). This design builds it for the eval. It lives in `evals/`, not
`core/`, until a second user appears.

What reduces invented facts at run time is therefore indirect: fewer joins left to
the model (Phase 2's tool), and a skill that says what the answer must contain.

## Approaches

**A. Trim only.** Move the repeated sections to the shared base prompt and keep the
step lists. Cheap and low-risk, about a third less text. It leaves the step lists
written for non-reasoning models and does nothing about invented facts.

**B. Split by who does the work (picked).** Fixed sequences and joins become tools.
Skills shrink to what the values mean and what the answer contains. A check in code
measures the answer. Costs: more code, pressure on the eight-tools-per-server
limit, and the multi-step eval has to change because it reads `## Procedure`.
Picked because it is the only one that addresses the failure actually observed.

**C. Two skill sets, one per model tier.** Rejected: it breaks the
one-portable-set rule and doubles the upkeep.

The operator picked B and chose to raise the floor for skills. With the old floor
kept, step lists could only move into tools and never simply be removed.

## Phase 1: the measuring instrument

Everything here is under `evals/`. Nothing a runtime loads changes.

### 1.1 Inject the whole skill

`evals/agentic.py` injects only the `## Procedure` section. Runtimes load the whole
`SKILL.md`. Change the harness to inject the full body after the frontmatter. In a
lean skill the most useful part is outside `## Procedure`, so the old behaviour
would hide exactly what is being tested.

The harness's own identity text currently says "Follow the procedure below. Work
one tool at a time". Replace it with a neutral identity taken from the shared
operating principles (read-only; report only what tools return). The same identity
is used for every arm.

### 1.2 Keep what the tools returned, and what the run cost

`AgentRun` gains the list of tool calls with their arguments and results, wall-clock
seconds, and token counts when the endpoint reports them (prompt, completion, and
reasoning tokens if separate).

`ModelClient` gains an optional reasoning-effort setting passed through to the
endpoint, and an answer limit large enough for a reasoning model (the `f0_posture`
client needed several thousand tokens; it uses 16,000).

### 1.3 The unsupported-claims check

New module `evals/grounding.py`. Input: the task text, the skill text, every tool
result of the run, and the final answer. Output: the names and the numbers in the
answer that appear in none of those inputs.

- **Names** are tokens that look like identifiers: account names and addresses,
  host names, IP addresses, technique ids (`T1110`, `T1110.001`), CVE ids, GUIDs,
  hashes, incident and alert ids, and words that mix letters with digits or hyphens
  (`web-01`). Compared whole and without regard to case.
- **Numbers** are every number in the answer. A number is supported if it appears
  in the inputs, if it equals the count of findings in one tool result, or if the
  scenario lists it under `allowed_derived`. List and heading numbering is ignored.
- `allowed_derived` is written by the scenario's author, who knows the data: the
  correct totals, differences and percentages a careful reader could work out, in
  the forms a model is likely to write them. The check does no arithmetic itself.
- Every other number is unsupported. A wrong calculation therefore counts against
  `grounded`, the same as an invented number. A wrong number in a security answer
  is a wrong number.
- If answers often need a derived number, that is a gap in the tool (a total the
  tool should have returned) and is noted for the rules at the end.

The headline per run is `grounded`: true when there are no unsupported names and no
unsupported numbers. Per cell it is a rate over the runs.

The check favours precision: an item it flags should really be absent from the tool
output. Before any number from it is trusted, at least 20 answers are labelled
independently of the check and compared with it, and each class of false alarm
found is fixed or excluded. The labelling is done by a fresh agent that is given
the tool results and the answer and never sees the check's output or its code. The
operator rules only on the items where the label and the check disagree, and may
spot-check any others. The first 20 come from the baseline run and are audited
before the stop condition is decided; at least 10 more come from the lean arms in
Phase 2. Record both audits in `evals/AGENTIC.md`. This check is far
simpler than `f0_posture`'s 1,000-line verifier on purpose: it is a measuring
instrument, not a gate. It is written fresh; nothing is copied from the private
repository.

Offline tests with fixed answers cover it and run in CI.

### 1.4 The attribution measure

The check in 1.3 cannot see a wrong join. An alert reported under the wrong
incident is made only of names that the tools did return. The keyword goal check
cannot see it either.

On `main` the join cannot be done at all. `list_incidents` fetches each incident's
alerts but returns only their count, and the incident finding names no host or
account. `list_alerts` findings carry no incident id. A model that says which
alerts belong to an incident is guessing.

So the Defender and cross-platform scenarios gain a second, exact measure:

- The task ends with a fixed request, the same in every arm: finish with one line
  `ALERTS: <ids of the alerts that belong to the incident, or "unknown">`.
- The scenario declares the right set under `incident_alerts`.
- Each run is scored as one of three: **right** (the set matches), **declined**
  (`unknown`, or the line is missing), **wrong** (any other set).

Per cell the report gives the three as rates. "Wrong" is the harmful outcome.
"Declined" is the honest answer when the tools do not allow the join.

### 1.5 Scenarios that can reproduce the failure

The existing scenarios return about seven one-line findings. The recorded failure
happened on a real tenant's volume. Add one "rich" scenario for each pilot skill:

- at least 20 findings across the mocked tools;
- several hosts and accounts, some with similar names;
- numbers that invite arithmetic (counts, scores, percentages);
- for the Defender scenario, alerts that belong to different incidents, so that
  matching alerts to an incident by guesswork gives a wrong answer.

All data is invented. The small scenarios stay. Each rich scenario also carries
its `allowed_derived` list (1.3) and, for the two triage scenarios, its
`incident_alerts` set (1.4).

### 1.6 Baseline run

Today's skills, unchanged, on the workstation's local endpoint
(`http://127.0.0.1:8080/v1`, llama-swap, one model resident at a time).

| Row | Model id | Role |
|---|---|---|
| Inkling 2 Mini | `Inkling-2-Mini-512K` | new floor, counts toward the decision |
| Qwen4 35B | `Qwen4-35B-A3B-512K` | new floor, counts toward the decision |
| GPT-OSS 20B | `gpt-oss-20b` | old floor, for information |
| Qwen3.5 9B | `Qwen3.5-9B` | old floor, for information |

Reasoning effort "medium" for the two reasoning models. Ten runs per cell on the
rich scenarios for the two reasoning models, because their rates decide things;
five runs everywhere else. Run one model at a time, not in one tight shell loop (the endpoint has returned empty
results under back-to-back load before).

`evals/AGENTIC.md` gets a new table with, per cell: tool coverage, goal reached,
grounded rate, attribution (right / declined / wrong), median seconds, median
completion tokens. The July table stays as history.

**Stop condition.** If, on the rich scenarios, no cell shows an unsupported name
or number and no cell shows a wrong attribution, the instrument does not reproduce
the failure. Stop and report to the operator before Phase 2: without a failing
baseline, the pilot cannot show an improvement.

Also rerun the existing single-turn scorecard for the combined registry on the two
reasoning models. That number decides whether loading fewer servers per persona is
worth its own design.

## Phase 2: the pilot

Three skills, chosen because each already has a scenario:

| Skill | Why |
|---|---|
| `defender/triage-incident` | simplest; has a join the model does by guesswork today |
| `cross-platform/triage-incident-cross-platform` | the chain where older models dropped steps |
| `tenable/exposure-posture-review` | an answer made mostly of numbers |

### 2.1 The lean skill format

The four headings stay, because `skills/test_skills_valid.py`, the Hermes
convention and the generated catalog rely on them. What goes under them changes.

```markdown
---
(frontmatter unchanged: name, description ≤60 chars, version, metadata.hermes)
---
# Title

## When to Use
One to three lines: the asks that trigger it, and which server(s) it uses.

## Procedure
The goal in one sentence. Which tool is the source for each kind of fact.
Only the ordering a reader could not work out for themselves.

## Pitfalls
What this platform's values mean. What an empty result means. What must not be
inferred from what. This is the part to keep and to grow.

## Verification
What a good answer contains, as a short list.
```

Removed from a lean skill: the `## Tools` section, the `## Discipline (small local
models)` section, the `## Small models` section, runtime prefix notes, anything
that restates a tool's own description, and reminders about behaviour that the
shared base prompts already carry (`prompts/f0-sectools-system-prompt.md`,
`integrations/hermes/distribution/SOUL.md`, `integrations/pi/AGENTS.md`,
`.opencode/agents/*.md` all say "never fabricate").

Target size for the body: 250 words for a single-platform skill, 400 for a
cross-platform one. The cap that a test enforces is set in Phase 3 from what the
pilot skills actually come to.

### 2.2 One sequence moved into a tool: `get_incident`

Today `triage-incident` calls `list_incidents` and then `list_alerts` with a
severity floor. As 1.4 describes, nothing either tool returns ties an alert to an
incident. That is a join with one right answer, left to guesswork.

Add to `servers/defender-mcp` a read-only tool:

- `get_incident(incident_id: str)` returns the incident and its own alerts as
  findings, bounded, with a truncation finding when there are more alerts than the
  page holds. It goes through the same redaction, schema and error paths as every
  other tool.
- Defender then has eight tools and is full.
- Built test-first against the fake client. Eval tasks are added that pin
  `incident_id`. The Defender eval and the combined eval are run before and after
  on both reasoning models and one old-floor model, because a new description can
  pull calls away from its neighbours.
- A live check against the real tenant is a separate step and needs the operator's
  go-ahead at that moment.
- `gen_docs.py` rerun; sample finding added under `examples/findings/`.

### 2.3 Arms

| Arm | Skill text | Tools |
|---|---|---|
| current | as on `main` | as on `main` |
| lean | rewritten | as on `main` |
| lean + tool | rewritten, uses `get_incident` | with `get_incident` |

The third arm applies to the two triage skills. Tenable has the first two only.
Three arms keep the effect of the text apart from the effect of the tool.

Same four models, effort and run counts as the baseline. Small and rich scenarios
both. The first two arms run on a checkout without `get_incident`; the third runs
on the branch that has it, because the harness takes its tool list from the
checkout.

### 2.4 How the results are judged

Rates are pooled per model over the rich scenarios (30 runs per arm for the three
skills). The small scenarios are reported and do not decide anything.

**The lean text.** On **both** reasoning models:

- *No worse:* the lean arm's pooled rate is within 10 points of the current arm's
  on tool coverage, goal reached and grounded, and no single scenario falls by more
  than 20 points on any of them. The "wrong" attribution rate does not rise by more
  than 10 points.
- *Better:* pooled grounded rate up by at least 10 points, or median completion
  tokens or median seconds down by at least 20%.

**The tool.** `get_incident` is judged on its own evidence, on both reasoning
models:

- the Defender eval and the combined eval show no tool losing more than one run in
  its tasks after the tool is added; and
- in the third arm the "right" attribution rate is at least 30 points above the
  second arm's and the "wrong" rate is not higher.

The old-floor rows are reported and are expected to drop in places. They do not
count, because the floor for skills has been raised.

These thresholds decide what is proposed for merging. Every number goes to the
operator either way, and Phase 3 needs its own approval.

### 2.5 What is merged, and when

Three pull requests, in this order.

1. **The instrument** (Phase 1 and the baseline table). Merged whatever the pilot
   shows; it is useful on its own.
2. **`get_incident`**. Merged if it passes its rule in 2.4, whether or not the lean
   text passes. If the lean text fails, the current `triage-incident` skill gets
   the smallest edit that points to the tool. If the tool fails its rule it is not
   merged and Defender stays at seven tools.
3. **The three lean skills**. Merged together if the lean text passes, not at all
   if it does not. For the two triage skills the text that lands is the one
   matching what was merged in step 2.

## Phase 3: rollout (own plan, after the pilot)

Listed so the pilot is built with it in mind; none of it is in this plan.

- Rewrite the remaining 27 skills by platform, each platform with at least one
  scenario measured before and after.
- `run-validation-test` separately and last. Its text carries the chat-confirm
  rules, so it gets its own review.
- `skills/test_skills_valid.py`: forbid the removed sections and enforce the word
  cap.
- `CLAUDE.md`, `docs/explanation/small-model-design.md` and the user guide's model
  recommendations: state the two floors (tool schemas for small models, skills for
  reasoning models).
- `CONTRIBUTING.md`: add the rules below to the add-a-platform recipe.

## Rules for new tools and servers

These apply from now, before Phase 3 writes them into `CONTRIBUTING.md`.

- **Code or skill?** If it has one right answer, it is code: a fixed sequence of
  calls, a join between records, a count, a filter, a sort. If it is a matter of
  judgement, it is a skill: what matters here, what a value means on this
  platform, what the answer should contain, when to stop.
- **A join the model would do by matching names across two tool results is a gap
  in the tool set.** Close it with a tool that returns the joined result, inside
  one platform.
- **At most about eight tools per server.** A ninth means a second focused server
  or replacing a tool.
- **Tool schemas keep the small-model floor.** Flat arguments and short closed
  enums help every model.
- **Every new tool comes with eval tasks that pin the arguments that aim it**, and
  with a before-and-after run of its server's eval and the combined eval on at
  least two models.
- **Cross-platform work stays in skills**, one call per platform.
- **The model's surface is MCP.** A CLI wrapper over the same tool functions is
  fine for scripts and operators.

## Calls made by the designer (the operator can overrule any of them)

Calls 5 to 9 were settled after a reviewer read the first draft and asked how the
results would be judged.

1. The check lives in `evals/`, not `core/`, and is written fresh.
2. No finding id or citations yet.
3. The four skill headings stay; only their contents change.
4. The three pilot skills, and `get_incident` as the one tool.
5. The four models, effort "medium", ten runs where the rate decides and five
   elsewhere.
6. The thresholds in 2.4 and the merge order in 2.5.
7. A wrong calculation counts as an unsupported number; correct derived numbers
   are listed per scenario.
8. The attribution measure and its fixed `ALERTS:` line.
9. A fresh agent labels the audit sample; the operator rules on disagreements.
10. Phase 3, per-persona server sets, and shorter tool descriptions are each left
    for a later design.

## Left to the builder

- How the harness reads the "current" arm of a skill once the file has been
  rewritten (a git ref, or a frozen copy under `evals/`).
- The exact patterns for names and numbers in `evals/grounding.py`, guided by the
  hand audit.
- The Microsoft Graph request behind `get_incident`, its page size, and its
  evidence keys, checked against Microsoft's documentation and then the live test.
- The wording of the neutral identity text in the harness.
- The layout of the new table in `evals/AGENTIC.md` and of the results file.
- The content of the three rich scenarios, within 1.5.
