# Multi-step (agentic) skill scorecard

The July 2026 table (older models, pre-grounding scoring) is kept in [AGENTIC-2026-07.md](AGENTIC-2026-07.md).

Endpoint `http://127.0.0.1:8080/v1` · generated 2026-12-05 · temperature: server default

One table per scenario, one row per model and arm (an arm is the skill text the run used). Columns: **coverage** and **goal** over all runs; **grounded** (the answer names nothing the tools did not return) and **attribution** (`right/declined/wrong`) over runs that did not error; **median s** and **median completion tokens** per run; **errors** is errored runs / runs. `err` = every run errored; `–` = not run or not available.

## defender-triage-incident

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 8.5 | 454 | 0/5 |
| Inkling 2 Mini | lean | 100% | 100% | 100% | – | 9.8 | 530 | 0/5 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 100% | – | 12.1 | 660 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 10.1 | 680 | 0/5 |
| Qwen4 35B | lean | 100% | 100% | 100% | – | 7.7 | 514 | 0/5 |
| Qwen4 35B | lean+tool | 100% | 100% | 100% | – | 9.0 | 565 | 0/5 |
| GPT-OSS 20B | current | 100% | 40% | 100% | – | 5.8 | 453 | 0/5 |
| GPT-OSS 20B | lean | 100% | 0% | 80% | – | 6.1 | 468 | 0/5 |
| GPT-OSS 20B | lean+tool | 100% | 0% | 80% | – | 11.1 | 883 | 0/5 |
| Qwen3.5 9B | current | 80% | 40% | 100% | – | 11.7 | 442 | 3/5 |
| Qwen3.5 9B | lean | 100% | 100% | 100% | – | 16.5 | 620 | 0/5 |
| Qwen3.5 9B | lean+tool | 90% | 60% | 100% | – | 16.2 | 613 | 2/5 |

## defender-triage-incident-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | 0%/90%/10% | 22.0 | 1054 | 0/10 |
| Inkling 2 Mini | lean | 100% | 100% | 90% | 0%/100%/0% | 14.2 | 630 | 0/10 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 90% | 100%/0%/0% | 15.7 | 728 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | 0%/80%/20% | 20.0 | 1212 | 0/10 |
| Qwen4 35B | lean | 100% | 100% | 100% | 0%/100%/0% | 20.3 | 1221 | 0/10 |
| Qwen4 35B | lean+tool | 100% | 100% | 80% | 100%/0%/0% | 10.6 | 676 | 0/10 |
| GPT-OSS 20B | current | 100% | 60% | 100% | 0%/40%/60% | 19.5 | 1112 | 0/5 |
| GPT-OSS 20B | lean | 80% | 100% | 100% | 0%/100%/0% | 10.5 | 747 | 0/5 |
| GPT-OSS 20B | lean+tool | 100% | 80% | 100% | 80%/0%/20% | 18.0 | 1295 | 0/5 |
| Qwen3.5 9B | current | 80% | 40% | 100% | 0%/50%/50% | 28.1 | 1004 | 3/5 |
| Qwen3.5 9B | lean | 70% | 100% | 100% | 0%/100%/0% | 27.2 | 1028 | 0/5 |
| Qwen3.5 9B | lean+tool | 100% | 60% | 100% | 100%/0%/0% | 17.6 | 657 | 2/5 |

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
| Inkling 2 Mini | lean | 100% | 100% | 100% | – | 19.1 | 1057 | 0/5 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 100% | – | 16.9 | 885 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 18.6 | 1225 | 0/5 |
| Qwen4 35B | lean | 96% | 100% | 100% | – | 25.1 | 1691 | 0/5 |
| Qwen4 35B | lean+tool | 100% | 100% | 100% | – | 18.4 | 1176 | 0/5 |
| GPT-OSS 20B | current | 96% | 0% | 75% | – | 18.4 | 1415 | 1/5 |
| GPT-OSS 20B | lean | 80% | 20% | 80% | – | 29.4 | 2325 | 0/5 |
| GPT-OSS 20B | lean+tool | 97% | 80% | 60% | – | 33.8 | 2637 | 0/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |
| Qwen3.5 9B | lean | 96% | 80% | 100% | – | 40.2 | 1537 | 1/5 |
| Qwen3.5 9B | lean+tool | 36% | 20% | 100% | – | 7.1 | 272 | 4/5 |

## triage-incident-cross-platform-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 82% | 100% | 80% | 0%/100%/0% | 30.5 | 1468 | 0/10 |
| Inkling 2 Mini | lean | 75% | 100% | 90% | 0%/100%/0% | 27.4 | 1320 | 0/10 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 90% | 100%/0%/0% | 27.4 | 1228 | 0/10 |
| Qwen4 35B | current | 98% | 100% | 90% | 0%/100%/0% | 46.2 | 2673 | 0/10 |
| Qwen4 35B | lean | 82% | 100% | 90% | 0%/100%/0% | 26.5 | 1558 | 0/10 |
| Qwen4 35B | lean+tool | 100% | 100% | 90% | 100%/0%/0% | 27.0 | 1551 | 0/10 |
| GPT-OSS 20B | current | 65% | 80% | 80% | 0%/80%/20% | 15.2 | 1001 | 0/5 |
| GPT-OSS 20B | lean | 85% | 80% | 100% | 0%/80%/20% | 25.0 | 1655 | 0/5 |
| GPT-OSS 20B | lean+tool | 84% | 40% | 60% | 100%/0%/0% | 28.4 | 2149 | 0/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |
| Qwen3.5 9B | lean | 75% | 40% | 100% | 0%/100%/0% | 56.3 | 1951 | 3/5 |
| Qwen3.5 9B | lean+tool | 80% | 20% | 100% | 100%/0%/0% | 36.8 | 1305 | 4/5 |

## Speed & footprint

Median wall-clock to drive **one scenario** end-to-end (multi-step loop against mock tools), across that model's cells, and resident **VRAM** where the endpoint reports it (Ollama `size_vram`).

| Model | median s / scenario | VRAM |
|---|---|---|
| Inkling 2 Mini | 16.3s | – |
| Qwen4 35B | 17.9s | – |
| GPT-OSS 20B | 14.9s | – |
| Qwen3.5 9B | 19.6s | – |

<!-- findings below: hand-annotated, preserved when the table is regenerated -->

## Baseline, 2026-12-05: current skills on reasoning models

**How it was run.** llama-swap at `127.0.0.1:8080`, mocked tools, arm `current` (the
skills as they are on this branch). Inkling 2 Mini at reasoning effort `medium`;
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
5. *Qwen3.5 9B returns an empty answer* on most runs of five scenarios.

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

- Whole numbers 0–10, and numbers written as words, are not checked.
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

All three arms are scored by the same claims check. The false-alarm forms found
in the new arms were fixed (each with a test) and every stored answer re-scored,
which changed 14 of 420 runs and no baseline cell.

**Verdicts** (`uv run python -m evals.pilot_verdict --date 2026-12-05`; the rule
was fixed before the runs; Inkling 2 Mini and Qwen4 35B decide, pooled over the
rich scenarios).

| | Inkling 2 Mini | Qwen4 35B | Verdict |
|---|---|---|---|
| Lean text: no worse than current | yes | yes | |
| Lean text: better (grounded +10 points, or tokens or seconds −20%) | yes: tokens 1,054 → 836 | no: grounded 90% → 97%, tokens 1,212 → 1,221, seconds 20.0 → 20.3 | **fail** |
| Tool: `ALERTS:`/`HOSTS:` right, `lean` → `lean+tool` | 0% → 100% | 0% → 100% | |
| Tool: wrong not higher | 0% → 0% | 0% → 0% | **pass** (answers) |

**What it shows.**

1. *With `get_incident` every deciding run named the incident's alerts and hosts
   correctly*: 40 of 40, against 0 of 40 without it. Coverage on the two rich
   triage scenarios rose to 100% in all four cells. The reference models follow:
   GPT-OSS 20B 80% and 100% right, Qwen3.5 9B right on every run that returned an
   answer (it still errors on two to four runs of five).
2. *The lean text removed wrong attribution without the tool.* Wrong `ALERTS:`
   lines fell from 5% (Inkling) and 10% (Qwen4) to 0%; every lean run declined.
3. *The lean text is not shorter to answer on Qwen4, taken over the three
   scenarios.* The pooled figure is the median of the scenario medians, so the one
   large change does not show in it: on the cross-platform scenario Qwen4 went from
   2,673 to 1,558 completion tokens and from 46 to 27 seconds, while its Defender
   and Tenable medians did not move.
4. *The lean text lowers coverage on the cross-platform scenario* (Inkling 82% →
   75%, Qwen4 98% → 82%): fewer pivots to other platforms. With the tool it is
   100% for both.
5. *The Tenable skill gained nothing from the rewrite* (it was already 222 words):
   Inkling grounded 80% → 70%, Qwen4 80% → 100%, tokens flat.

**Audit of the new arms.** Ten answers (one per deciding model, rich scenario and
arm) were read by a separate reader that saw only the task, the tool results and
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

**Errors that remain with the tool** (reported by the check, deciding models):
a garbled file path (`C:\Users\Pb.Dmp` for `C:\Users\Public\dbg.dmp`), a wrong
interval ("38 minutes before" an alert that is 15 minutes away), a process name
from general knowledge (`scm.exe`), and the rounded "~09:00".

**Routing (single-call eval, temperature 0, three runs a task).** The spec's rule
for the tool is that no existing tool loses more than one run in its tasks.

- Defender suite alone: no existing task changed on any model (Inkling 93% → 94%
  overall, Qwen4 and GPT-OSS 100% → 100%); `get_incident`'s own three tasks are
  100% on all three.
- All servers together (59 tools): Qwen4 unchanged (95% → 95%). GPT-OSS 20B
  (reference) 94% → 92%. Inkling fell from 313 to 303 correct of 354 on the 118
  existing tasks, and five tools lost two or more runs. **As built, the rule fails
  for Inkling.** The lost runs went to other platforms' tools, not to
  `get_incident`, except one task (a containment request that mentions an
  incident number).

Controls on Inkling, same 118 tasks:

| Tool list | Correct of 354 | Tools losing more than one run |
|---|---|---|
| before (58 tools) | 313 | – |
| `get_incident` and the sentence this branch added to `list_alerts` | 303 | 5 |
| `get_incident` alone, `list_alerts` as before | 315 | 0 |
| a neutral 59th tool in the same position (licence usage) | 316 | 1 |
| a neutral 59th tool (backup job) | 309 | 5 |
| a neutral 59th tool (print queue) | 310 | 2 |

Two readings follow. The tool alone does not cost Inkling anything measurable;
the loss appears with the sentence added to `list_alerts`. And the rule is
stricter than this suite's noise on Inkling: all three neutral additions fail it.
A change anywhere in a 59-tool list moves eight to thirteen borderline tasks at
temperature 0, in both directions.
