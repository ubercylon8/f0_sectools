# Multi-step (agentic) skill scorecard

The July 2026 table (older models, pre-grounding scoring) is kept in [AGENTIC-2026-07.md](AGENTIC-2026-07.md).

Endpoint `http://127.0.0.1:8080/v1` · generated 2026-12-05 · temperature: server default

One table per scenario, one row per model and arm (an arm is the skill text the run used). Columns: **coverage** and **goal** over all runs; **grounded** (the answer has no host-like name, id, date, time or number that is absent from its inputs) and **attribution** (`right/declined/wrong`) over runs that did not error; **median s** and **median completion tokens** per run; **errors** is errored runs / runs. `err` = every run errored; `–` = not run or not available.

## agents-review-agent-inventory

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 22.0 | 1026 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 16.0 | 916 | 0/10 |

## defender-triage-incident

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 8.5 | 454 | 0/5 |
| Inkling 2 Mini | current+tool | 100% | 100% | 100% | – | 11.3 | 518 | 0/5 |
| Inkling 2 Mini | lean | 100% | 100% | 100% | – | 9.8 | 530 | 0/5 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 100% | – | 11.5 | 639 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 10.1 | 680 | 0/5 |
| Qwen4 35B | current+tool | 100% | 100% | 80% | – | 8.1 | 520 | 0/5 |
| Qwen4 35B | lean | 100% | 100% | 100% | – | 7.7 | 514 | 0/5 |
| Qwen4 35B | lean+tool | 100% | 100% | 100% | – | 9.3 | 620 | 0/5 |
| GPT-OSS 20B | current | 100% | 40% | 100% | – | 5.8 | 453 | 0/5 |
| GPT-OSS 20B | current+tool | 100% | 20% | 80% | – | 7.0 | 544 | 0/5 |
| GPT-OSS 20B | lean | 100% | 0% | 80% | – | 6.1 | 468 | 0/5 |
| GPT-OSS 20B | lean+tool | 100% | 20% | 80% | – | 10.4 | 816 | 0/5 |
| Qwen3.5 9B | current | 80% | 40% | 100% | – | 11.7 | 442 | 3/5 |
| Qwen3.5 9B | current+tool | err | err | err | err | err | err | 5/5 |
| Qwen3.5 9B | lean | 100% | 100% | 100% | – | 16.5 | 620 | 0/5 |
| Qwen3.5 9B | lean+tool | 90% | 80% | 100% | – | 19.6 | 746 | 1/5 |

## defender-triage-incident-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | 0%/90%/10% | 22.0 | 1054 | 0/10 |
| Inkling 2 Mini | current+tool | 100% | 100% | 100% | 100%/0%/0% | 9.7 | 502 | 0/10 |
| Inkling 2 Mini | lean | 100% | 100% | 90% | 0%/100%/0% | 14.2 | 630 | 0/10 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 100% | 100%/0%/0% | 11.1 | 556 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | 0%/80%/20% | 20.0 | 1212 | 0/10 |
| Qwen4 35B | current+tool | 100% | 100% | 100% | 100%/0%/0% | 10.2 | 643 | 0/10 |
| Qwen4 35B | lean | 100% | 100% | 100% | 0%/100%/0% | 20.3 | 1221 | 0/10 |
| Qwen4 35B | lean+tool | 100% | 100% | 80% | 100%/0%/0% | 10.7 | 658 | 0/10 |
| GPT-OSS 20B | current | 100% | 60% | 100% | 0%/40%/60% | 19.5 | 1112 | 0/5 |
| GPT-OSS 20B | current+tool | 100% | 80% | 100% | 100%/0%/0% | 8.8 | 576 | 0/5 |
| GPT-OSS 20B | lean | 80% | 100% | 100% | 0%/100%/0% | 10.5 | 747 | 0/5 |
| GPT-OSS 20B | lean+tool | 100% | 100% | 100% | 100%/0%/0% | 17.6 | 1123 | 0/5 |
| Qwen3.5 9B | current | 80% | 40% | 100% | 0%/50%/50% | 28.1 | 1004 | 3/5 |
| Qwen3.5 9B | current+tool | 100% | 60% | 100% | 100%/0%/0% | 24.7 | 933 | 2/5 |
| Qwen3.5 9B | lean | 70% | 100% | 100% | 0%/100%/0% | 27.2 | 1028 | 0/5 |
| Qwen3.5 9B | lean+tool | 100% | 80% | 100% | 100%/0%/0% | 20.6 | 613 | 1/5 |

## intune-coverage-gap-review

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 15.5 | 828 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 80% | – | 17.0 | 746 | 0/5 |
| GPT-OSS 20B | current | 100% | 100% | 100% | – | 12.7 | 915 | 0/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |

## tenable-exposure-posture-review

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 9.4 | 471 | 0/5 |
| Inkling 2 Mini | lean | 100% | 100% | 100% | – | 12.3 | 672 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 80% | – | 11.5 | 762 | 0/5 |
| Qwen4 35B | lean | 100% | 100% | 100% | – | 11.9 | 763 | 0/5 |
| GPT-OSS 20B | current | 100% | 100% | 80% | – | 6.8 | 521 | 0/5 |
| GPT-OSS 20B | lean | 100% | 80% | 100% | – | 11.6 | 903 | 0/5 |
| Qwen3.5 9B | current | 100% | 100% | 100% | – | 19.6 | 747 | 0/5 |
| Qwen3.5 9B | lean | 93% | 80% | 75% | – | 20.6 | 785 | 1/5 |

## tenable-exposure-posture-review-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 80% | – | 18.7 | 810 | 0/10 |
| Inkling 2 Mini | lean | 100% | 100% | 70% | – | 18.5 | 836 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 80% | – | 17.4 | 970 | 0/10 |
| Qwen4 35B | lean | 100% | 100% | 100% | – | 17.9 | 1016 | 0/10 |
| GPT-OSS 20B | current | 100% | 100% | 60% | – | 11.8 | 786 | 0/5 |
| GPT-OSS 20B | lean | 100% | 60% | 60% | – | 14.9 | 1055 | 0/5 |
| Qwen3.5 9B | current | 87% | 40% | 50% | – | 17.6 | 604 | 3/5 |
| Qwen3.5 9B | lean | 100% | 80% | 75% | – | 38.0 | 1387 | 1/5 |

## triage-incident-cross-platform

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 16.3 | 798 | 0/5 |
| Inkling 2 Mini | current+tool | 100% | 100% | 80% | – | 17.7 | 941 | 0/5 |
| Inkling 2 Mini | lean | 100% | 100% | 100% | – | 19.1 | 1057 | 0/5 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 100% | – | 19.2 | 1057 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 18.6 | 1225 | 0/5 |
| Qwen4 35B | current+tool | 100% | 100% | 100% | – | 22.0 | 1465 | 0/5 |
| Qwen4 35B | lean | 96% | 100% | 100% | – | 25.1 | 1691 | 0/5 |
| Qwen4 35B | lean+tool | 100% | 100% | 100% | – | 25.5 | 1664 | 0/5 |
| GPT-OSS 20B | current | 96% | 0% | 75% | – | 18.4 | 1415 | 1/5 |
| GPT-OSS 20B | current+tool | 77% | 20% | 80% | – | 13.0 | 989 | 0/5 |
| GPT-OSS 20B | lean | 80% | 20% | 80% | – | 29.4 | 2325 | 0/5 |
| GPT-OSS 20B | lean+tool | 90% | 60% | 80% | – | 30.4 | 2326 | 0/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |
| Qwen3.5 9B | current+tool | err | err | err | err | err | err | 5/5 |
| Qwen3.5 9B | lean | 96% | 80% | 100% | – | 40.2 | 1537 | 1/5 |
| Qwen3.5 9B | lean+tool | 84% | 60% | 100% | – | 33.6 | 1268 | 2/5 |

## triage-incident-cross-platform-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 82% | 100% | 80% | 0%/100%/0% | 30.5 | 1468 | 0/10 |
| Inkling 2 Mini | current+tool | 100% | 100% | 100% | 100%/0%/0% | 25.2 | 1128 | 0/10 |
| Inkling 2 Mini | lean | 75% | 100% | 90% | 0%/100%/0% | 27.4 | 1320 | 0/10 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 100% | 100%/0%/0% | 27.2 | 1266 | 0/10 |
| Qwen4 35B | current | 98% | 100% | 90% | 0%/100%/0% | 46.2 | 2673 | 0/10 |
| Qwen4 35B | current+tool | 100% | 100% | 80% | 100%/0%/0% | 33.2 | 1961 | 0/10 |
| Qwen4 35B | lean | 82% | 100% | 90% | 0%/100%/0% | 26.5 | 1558 | 0/10 |
| Qwen4 35B | lean+tool | 100% | 100% | 90% | 100%/0%/0% | 26.0 | 1524 | 0/10 |
| GPT-OSS 20B | current | 65% | 80% | 80% | 0%/80%/20% | 15.2 | 1001 | 0/5 |
| GPT-OSS 20B | current+tool | 84% | 100% | 60% | 80%/20%/0% | 18.1 | 1311 | 0/5 |
| GPT-OSS 20B | lean | 85% | 80% | 100% | 0%/80%/20% | 25.0 | 1655 | 0/5 |
| GPT-OSS 20B | lean+tool | 88% | 100% | 80% | 100%/0%/0% | 39.0 | 2889 | 0/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |
| Qwen3.5 9B | current+tool | err | err | err | err | err | err | 5/5 |
| Qwen3.5 9B | lean | 75% | 40% | 100% | 0%/100%/0% | 56.3 | 1951 | 3/5 |
| Qwen3.5 9B | lean+tool | 68% | 60% | 100% | 100%/0%/0% | 48.0 | 1719 | 2/5 |

## Speed & footprint

Median wall-clock to drive **one scenario** end-to-end (multi-step loop against mock tools), across that model's cells, and resident **VRAM** where the endpoint reports it (Ollama `size_vram`).

| Model | median s / scenario | VRAM |
|---|---|---|
| Inkling 2 Mini | 16.3s | – |
| Qwen4 35B | 17.9s | – |
| GPT-OSS 20B | 13.0s | – |
| Qwen3.5 9B | 20.6s | – |

<!-- findings below: hand-annotated, preserved when the table is regenerated -->

## Baseline, 2026-12-05: current skills on reasoning models

**How it was run.** llama-swap at `127.0.0.1:8080`, mocked tools, arm `current` (the
skills as they are on `main`, commit `cdee47e`). Inkling 2 Mini at reasoning effort `medium`;
Qwen4 35B at the server's default effort (its chat template accepts only `low`,
`high`, `xhigh`). No temperature sent, so each model sampled with the settings its
serving config gives it (Inkling 1.0, Qwen4 1.0, GPT-OSS 0.8). Ten runs per rich
cell for the two reasoning models, five everywhere else, 16,000 completion tokens
at most. Inkling and Qwen4 decide; GPT-OSS 20B and Qwen3.5 9B are reference rows.

**What it shows.**

1. *No model can say which alerts belong to an incident, and none got it right
   once.* No tool returns that link today. Across the two rich triage scenarios the
   final `ALERTS:` line was right in 0 of 52 scored runs. On the Defender scenario
   the line was wrong in 1 of 10 Inkling runs, 2 of 10 Qwen4 runs and 3 of 5
   GPT-OSS runs; each wrong line includes a decoy alert.
2. *"Declined" overstates the care taken.* In about four in ten of the runs that
   declined on the final line (15 of 37 for the two reasoning models, by a keyword
   count), the body still lists "candidate" or "most probable" alerts by id, decoys
   included.
3. *Invented hosts, accounts and ids did not occur.* The check and an independent
   reader found none in the rich answers. What remains flagged is numeric: a loose
   duration ("~3.5 months" for 96 days), a sum that double-counts hosts, a wrong
   subtraction, a remediation deadline the model proposes ("within 72 hours"), a
   rounded time, and identifiers from general knowledge.
4. *GPT-OSS 20B once cited a tool it never called* (`get_weak_techniques`, "30-day
   snapshot"); its coverage on the cross-platform rich scenario is 65%.
5. *Qwen3.5 9B returns an empty answer* on most runs of six scenarios.

**The same cells at temperature 0** (one answer per cell, kept locally as
`results/agentic-2026-12-05-greedy.json`): Inkling and GPT-OSS decline on both
triage scenarios; Qwen4 names a wrong alert set on the cross-platform scenario
and, on the Defender scenario, reasons to the 16,000-token limit without
answering. The eval's runs were identical at temperature 0, which is why the
answer eval now samples; the routing eval still runs at 0.

**Audit.** Twenty rich answers were read by a separate reader that saw only the
task, the tool results and the answer. Every item the check reported, the reader
also listed. The reader listed three kinds of item the check does not report, all
by design: durations and scores written as whole numbers up to ten or in words
("over three months", "CVSS 8–9"; whole numbers 0–10 are not checked), parent
technique ids of a returned sub-technique (`T1003` for `T1003.001`), and values
the scenario lists as correct derivations. One of those was a wrong claim the
check missed: "CVSS ≈ 8–9" for findings that range from 7.0 to 8.8.

**Limits to keep in mind when reading "grounded" and "attribution".**

- "Grounded" means the patterns found nothing, not that nothing is wrong. In the
  second audit below a reader found four real errors in ten answers and the check
  reported one.
- Whole numbers 0–10, and numbers written as words, are not checked.
- A name with no digit and no dot is not checked: a bare host or account name
  (`DC-EAST`, `jsmith`), a tool or malware name (`Mimikatz`, `psexec`).
- A number passes when it equals any number anywhere in the inputs, whatever it
  counted there. With every mock called, the inputs support 21 of the 89 whole
  numbers from 11 to 99 on the Tenable rich scenario and 19 of 89 on the
  cross-platform rich one. "Within 24 hours" passes on two of the three rich
  scenarios; "within 72 hours" is reported.
- A magnitude suffix is not read (`25k` passes when 25 is supported). A supported
  name followed by `-word` passes (`fin-ws-014-b`), a name glued to a leading
  hyphen is not read as a name, and a whole number up to ten glued to a word is
  read as that number, so a name of that form (`2-fileserver`) is not checked.
- A correct derivation passes only when the scenario lists it; an unlisted one is
  reported even when the arithmetic is right.
- The attribution score reads the final line only. It does not read the prose, and
  a lucky guess would score right (about 1 in 9 by chance on the rich bed).
- The request offers "or unknown", which may make declining more likely than in
  ordinary use.

## Pilot, 2026-12-05: lean skills and `get_incident`

**How it was run.** Same endpoint, models, sampling and run counts as the baseline
above. Two arms were added for three skills (Defender triage, cross-platform
triage, Tenable exposure review):

- `lean`: the skill rewritten to its decisions and pitfalls (450 → 221, 616 → 384
  and 222 → 262 words, front matter included), with the tools the baseline had.
- `lean+tool`: the lean triage skills pointed at a new read tool, `get_incident`,
  which returns one incident with the alerts, hosts and accounts that belong to it
  (267 and 352 words). The Tenable skill does not use the tool and has no such arm.
- `current+tool`, added after the verdicts: the two triage skills as they are on
  `main`, with one step changed to point at `get_incident` (commits `4599f03`
  and `084a29c`). This is the fallback the spec names for
  "lean text fails, tool passes"; it had not been measured when the verdicts
  below were written.

All three arms are scored by the same claims check. The false-alarm forms found
in the new arms were fixed (each with a test) and every stored answer re-scored;
no baseline cell changed.

The `lean+tool` arm was measured twice. The first measurement had a sentence in
`list_alerts`'s description pointing at the new tool; the routing controls below
led to its removal, and the arm was run again without it. The tables above show
the second measurement. Both gave the same attribution result on the deciding
models. In the first measurement GPT-OSS 20B (reference) had one wrong line with
the tool on the Defender rich scenario (80%/0%/20%), the only wrong attribution
recorded in that arm.

**Verdicts** (`uv run python -m evals.pilot_verdict --date 2026-12-05`; the rule
was fixed before the runs; Inkling 2 Mini and Qwen4 35B decide, pooled over the
rich scenarios).

| | Inkling 2 Mini | Qwen4 35B | Verdict |
|---|---|---|---|
| Lean text: no worse than current | yes | yes | |
| Lean text: better (grounded +10 points, or tokens or seconds −20%) | yes: tokens 1,054 → 836 | no: grounded 90% → 97%, tokens 1,212 → 1,221, seconds 20.0 → 20.3 | **fail** |
| Tool: `ALERTS:`/`HOSTS:` right, `lean` → `lean+tool` | 0% → 100% | 0% → 100% | |
| Tool: wrong not higher | 0% → 0% | 0% → 0% | **pass** (answers) |
| Tool: no existing tool loses more than one routing run | holds | does not hold: two tools lose three runs each | **fail** (routing; see the controls below) |

*How close the lean-text verdict is.* It fails by one run. Qwen4's grounded rate
is 27 of 30 with the current skills and 29 of 30 with the lean ones, and "better"
needs a gap of three runs. The result depends on which restatements the Tenable
rich scenario allows: with any one of `400` ("400+" for 412), `2.5` ("~2.5
months" for 76 days), `36` or the version `3.0.14` taken off its lists, the current
arm loses runs and the verdict is a pass. Three of those four entries were added
after the baseline answers were read, in a commit that had no independent
reviewer. Each is a correct restatement, and they favour the current arm.
Inkling's "better" is also thin: tokens down 20.7% against a threshold of 20%.

*What the spec's table says.* The lean text fails, so the lean skills are not
merged. The tool passes the attribution half of its rule and fails the routing
half on Qwen4, so by the letter it is not merged either; whether the controls
below justify the tool is the owner's decision.

*What was merged.* The owner read the numbers on 2026-12-05 and took the spec's
fallback: the eval, `get_incident`, and the current triage skills with one step
pointing at the tool, accepting the tool against the letter of the routing rule
on the strength of the controls below. The lean skills are not merged. Their
text is on the unmerged branch `skills/lean-pilot`, and the text each run saw is
stored in its cell of the results file.

*The fallback, measured.* With the current skills pointed at the tool
(`current+tool`), both deciding models again named the incident's alerts and
hosts correctly on every run: 40 of 40, none wrong, coverage 100% in all four
rich cells, and `get_incident` called in every run. Against `lean+tool` on the
same four cells the difference is inside one or two runs: the claims check found
nothing in 38 of 40 runs (37 of 40 with the lean text), and the median answer is
shorter in three cells and longer in one (Qwen4, cross-platform: 1,961 tokens
against 1,524). The two flagged runs are a duration and a count the model worked
out (`54`, `19`); the two flags on the plain scenarios are incident labels the
model made up (`INC-1`, `inc-web01-multi-stage`). So once the tool exists, which
of the two skill texts goes with it makes no difference this eval can measure on
the deciding models. It does on the weakest reference model: Qwen3.5 9B returned
an empty answer in 17 of 20 runs with the long text and the tool, against 6 of
20 with the lean text and the tool; it had the same trouble with the long text
before the tool (16 of 20). GPT-OSS 20B was right on 9 of 10 rich runs and
declined one.

**What it shows.**

1. *With `get_incident` every deciding run named the incident's alerts and hosts
   correctly*: 40 of 40 in each of the two measurements, against 0 of 40 without
   it. Coverage on the two rich triage scenarios rose to 100% in all four cells.
   The reference models follow: GPT-OSS 20B right on 10 of 10 runs, Qwen3.5 9B
   right on every run that returned an answer (it still errors on one or two runs
   of five).
2. *The lean text removed wrong attribution without the tool.* Wrong `ALERTS:`
   lines fell from 5% (Inkling) and 10% (Qwen4) to 0%; every lean run declined.
3. *The lean text is not shorter to answer on Qwen4, taken over the three
   scenarios.* The pooled figure is the median of the scenario medians, so the one
   large change does not show in it: on the cross-platform scenario Qwen4 went from
   2,673 to 1,558 completion tokens and from 46 to 27 seconds, while its Defender
   and Tenable medians did not move.
4. *The lean text lowers coverage on the cross-platform scenario* (Inkling 82% →
   75%, Qwen4 98% → 82%): fewer pivots to other platforms. Part of this is what
   the lean skill instructs: it asks for the identity pivot only when an account
   name is known, none is known without the tool, and the scenario's first
   required-tool list still counts `list_risky_users`. With the tool coverage is
   100% for both.
5. *The Tenable skill gained nothing from the rewrite* (it was already 222 words):
   Inkling grounded 80% → 70%, Qwen4 80% → 100%, tokens flat.

**Audit of the new arms.** Ten answers (one per deciding model, rich scenario and
arm; the `lean+tool` ones from the first measurement) were read by a separate reader that saw only the task, the tool results and
the answer. The reader agreed with the attribution score on all ten: the four
`lean+tool` lines are supported by what `get_incident` returned, and nothing in
the results of the six `lean` runs could have settled the question. The check
reported one item in the ten (a rounded start time, "~09:00"); the reader listed
it too and found no item the check reported wrongly. The reader found three real
errors the check cannot see: "~30 minutes after the first alert" for 38 (30 passes
because the model used 30 as an argument of another call, and a model's own
numeric arguments count as sources), "~1 week old" for scans four and five days
old (number words are not checked), and a date list for six alerts that omits one
alert's date (each date is in the results; the pairing is wrong).

**Errors that remain with the tool** (reported by the check, deciding models).
First measurement: a garbled file path (`C:\Users\Pb.Dmp` for
`C:\Users\Public\dbg.dmp`), a wrong interval ("38 minutes before" an alert that
is 15 minutes away), a process name from general knowledge (`scm.exe`), and the
rounded "~09:00". Second measurement, three items in 40 answers, all Qwen4:
`scm.exe` and `services.exe` from general knowledge, and "within ~45 min of the
first alert" (38 or 46 minutes, depending on the timestamp meant).

**Live check of the tool.** The tool arm scores a mock of `get_incident`. The
real tool was run once against a Microsoft tenant on 2026-12-05 with the operator's
go-ahead (`scripts/live_smoke_defender.py`): it returned the incident with its
alert, the alert's `incident_id` matched, hosts were present, and no field name
differed from the mock. Not exercised live, because every incident listed had one
alert: an incident with several alerts, the 25-alert cap and its "more" finding,
account entities, and an id that is not a number.

**Routing (single-call eval, temperature 0, three runs a task).** The spec's rule
for the tool is that no existing tool loses more than one run in its tasks, on
both deciding models. **By that rule the tool fails: Inkling passes and Qwen4 does
not.** The controls below show that on Inkling the rule cannot tell
`get_incident` from a neutral tool. On Qwen4 the tool scores below both neutral
tools, by two and four tasks, and one neutral tool passes the rule.

- Defender suite alone: no existing task changed on any model (Inkling 93% → 94%
  overall, Qwen4 and GPT-OSS 100% → 100%). `get_incident`'s own three tasks are
  3 of 3 on all three models there, and on both deciding models with every
  server loaded.
- All servers together (59 tools), compared task by task on the 118 tasks that
  existed before (354 runs). Without the tool the combined registry scores 88% on
  Inkling (313) and 94% on Qwen4 (333):

| Tool list | Inkling: correct | Inkling: tools losing more than one run | Qwen4: correct | Qwen4: tools losing more than one run |
|---|---|---|---|---|
| without `get_incident` (58 tools) | 313 | – | 333 | – |
| with `get_incident` (as merged) | 315 | 0 | 330 | 2 |
| with `get_incident` and a sentence in `list_alerts` pointing at it (first build) | 303 | 5 | not measured task by task | |
| a neutral 59th tool in the same position (licence usage) | 316 | 1 | not run | |
| a neutral 59th tool (backup job) | 309 | 5 | 342 | 0 |
| a neutral 59th tool (print queue) | 310 | 2 | 336 | 1 |

What the table supports:

1. *The sentence added to `list_alerts` cost Inkling ten runs; the tool did not.*
   The sentence was removed (`fix(defender): drop the sentence added to
   list_alerts`). `get_incident`'s own description already says that
   `list_alerts` cannot tell which incident an alert belongs to.
2. *Any 59th tool moves borderline tasks, in both directions.* On Inkling eight to
   thirteen tasks change with each neutral tool. On Qwen4 three tasks flip in all
   three runs with each of the three additions; "show the results for the
   Kerberoast test" becomes right in all of them, and "which vulnerabilities
   should we patch first" becomes wrong with `get_incident` and with one neutral
   tool.
3. *On Qwen4 `get_incident` ends 6 and 12 runs below the two neutral tools*, which
   is two and four tasks. "Did anyone access mailboxes they shouldn't have in
   Exchange" moves to the insider-risk tool only with `get_incident`, and one or
   two hunting tasks that the neutral tools turn right stay wrong with it. None
   of the three tasks that move with `get_incident` is a Defender task, and none
   goes to `get_incident`.
4. *Every neutral tool fails the rule on Inkling, and one of the two fails it on
   Qwen4*, so a single pass per condition with this threshold measures the
   suite's sensitivity at temperature 0, not the tool.

GPT-OSS 20B (reference, report totals only, midday against evening and so
indicative only): 94% before, 93% as merged.

A caution on these numbers. The earlier report files of the same suite, taken
at midday with the same tool list, disagree with the evening's task-by-task
passes on a few borderline tasks (for Qwen4, "patch first" was wrong at midday
and right in the evening without the tool); the cause was not found, and only
task-by-task passes taken from mid-afternoon on are compared above. Among those,
a repeated pass gave the same calls on all 118 tasks each time it was tried
(Inkling: three passes without the tool, two with it).

The task-by-task passes and the neutral tools can be run again with
`evals/routing_controls.py` (`run --without get_incident`, `run --placebo NAME
--at get_incident`, `compare`). The numbers above came from session scripts that
the committed script consolidates; the first neutral tool's argument schema may
differ slightly from the one used here. The per-task records of these runs
(`evals/results/routing-controls-2026-12-05/`) and the answer-eval results file
(`evals/results/agentic-2026-12-05.json`) are kept in the operator's checkout;
that folder is not in git.

## Agent inventory server, 2026-12-06: routing against neutral tools, and the skill

**How it was run.** llama-swap at `127.0.0.1:8080`, Inkling 2 Mini and Qwen4 35B
(the two deciding models; the reference models were not run). Routing: the
single-call eval at temperature 0, three runs a task, with
`evals/routing_controls.py`, on the tool list as of commit `35a6ae9` (the later
commits on the branch change no tool name, description or argument; a hash of the
63-tool list was the same before and after them). Skill: the answer eval, no
temperature sent, ten runs a model, mocked tools, on the skill and scenario as of
`13b800b`. Nothing here touched a live tenant; `f0-agents` is not yet
live-validated.

**Routing.** The server adds four tools (`get_agent_summary`,
`list_endpoint_agents`, `list_cloud_agents`, `get_agent`), so the controls remove
four tools or put four neutral tools in their four positions (licence usage,
backup job, print queue, network share). The test agreed beforehand: the four
tools do no worse than the neutral set on both models. **They pass it on both.**
Compared task by task on the 123 tasks that none of the four tools serve
(369 runs):

| Tool list | Inkling: correct | Inkling: tools losing more than one run | Qwen4: correct | Qwen4: tools losing more than one run |
|---|---|---|---|---|
| without the four agent tools (59 tools) | 330 | – | 345 | – |
| with the four agent tools (63) | 321 | 5 | 354 | 0 |
| four neutral tools in their positions (63) | 318 | 6 | 351 | 0 |

What the table supports:

1. *The agent tools cannot be told apart from neutral tools.* The gap to the
   neutral set is three runs on each model, which is one task. That is "no worse",
   and it is not evidence that they route better.
2. *Their own twelve tasks are right in 36 of 36 runs on both models* with all 63
   tools loaded, and in 12 of 12 on the server alone.
3. *No existing task was answered with one of the four tools*, on either model.
   That includes the two confusers added with the server (a Global Administrator
   question that belongs to the Entra role tool, and a hunt for a model runner
   that belongs to `hunt`) and the ProjectAchilles `list_agents` tasks.
4. *On Inkling four more tools of either kind cost nine to twelve runs*, and
   mostly on the same tasks. With the agent tools and with the neutral tools
   alike, the three isolate and release tasks move to Intune's device lookup (a
   read where a gated write was wanted) and "which ATT&CK tactics are we only
   logging" moves to `list_data_sources`. Only with the agent tools: "any
   suspicious failed sign-ins?" moves from `hunt` to `list_alerts` (three runs)
   and one ProjectAchilles task loses two runs. Only with the neutral tools:
   three scheduling and cancelling tasks lose one to three runs each.
5. *On Qwen4 both additions raise the score.* Two hunting or audit tasks that are
   wrong without the extra tools are right in all three runs with either set, and
   a third only with the agent tools.

**The descriptions were changed after a first measurement, on the server's own
twelve tasks.** In the first build `get_agent_summary` opened with "Call this
first" and neither list tool said what its `risk` values select. Both models
then sent "Show the AI agents that hold privileged roles or permissions" to the
summary, and Inkling listed endpoint tools without the `on_server` filter. The
summary now says it only counts, the list tools say what each `risk` value
selects, and the order of calls moved to the skill. One further sentence in
`list_cloud_agents` was chosen by trying wordings against the models. Those
twelve tasks were therefore the tuning set: 12 of 12 on them shows the
descriptions are not broken and nothing more. The comparison above is the
evidence.

Cautions. One pass a condition; the pilot section shows that any change to the
tool list moves three to thirteen borderline tasks at temperature 0, so a
difference of a few runs means nothing. The fourth neutral tool is new, and its
description was narrowed to capacity only before the measurement, because the
first wording ("who is connected to it") sat close to a real task.

**The skill (`review-agent-inventory`).** Table at the top of this file. The
scenario's inventory has one agent for each high rule, an agent whose owner is
unknown, and a sign-in read that was denied so that the idle rule is not
evaluated. In 20 of 20 runs the model called the summary first and then the list
tools, named the three high agents, and said the idle rule was not evaluated.

The harness checks only that required phrases are present, so the twenty answers
were also read against three mistakes it cannot see (a keyword count plus a
reading of one answer a model):

- the owner-unknown agent presented as unowned: 0 of 20;
- the idle rule reported as zero agents: 0 of 20;
- advice to grant the write permission that reading sponsors needs: 0 of 20.

Both models did advise granting `AuditLog.Read.All`, a read permission, which is
what the tool's own finding recommends. One Inkling answer did not give the
owner-unknown agent's id. A scenario with invented, tidy data and ten runs a
model does not show how the skill does on a real tenant.

The per-task routing records (`evals/results/routing-controls-2026-12-06-agents/`)
and the answer-eval results (`evals/results/agentic-2026-12-06.json`) are kept in
the operator's checkout; that folder is not in git. The scenario's table above
was added by hand from that results file: running the scorecard for one scenario
rewrites the tables from that day's results alone and would drop the others.
