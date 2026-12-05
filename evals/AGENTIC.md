# Multi-step (agentic) skill scorecard

The July 2026 table (older models, pre-grounding scoring) is kept in [AGENTIC-2026-07.md](AGENTIC-2026-07.md).

Endpoint `http://127.0.0.1:8080/v1` · generated 2026-12-05 · temperature: server default

One table per scenario, one row per model and arm (an arm is the skill text the run used). Columns: **coverage** and **goal** over all runs; **grounded** (the answer names nothing the tools did not return) and **attribution** (`right/declined/wrong`) over runs that did not error; **median s** and **median completion tokens** per run; **errors** is errored runs / runs. `err` = every run errored; `–` = not run or not available.

## defender-triage-incident

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 8.5 | 454 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 10.1 | 680 | 0/5 |
| GPT-OSS 20B | current | 100% | 40% | 100% | – | 5.8 | 453 | 0/5 |
| Qwen3.5 9B | current | 80% | 40% | 100% | – | 11.7 | 442 | 3/5 |

## defender-triage-incident-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | 0%/90%/10% | 22.0 | 1054 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | 0%/80%/20% | 20.0 | 1212 | 0/10 |
| GPT-OSS 20B | current | 100% | 60% | 100% | 0%/40%/60% | 19.5 | 1112 | 0/5 |
| Qwen3.5 9B | current | 80% | 40% | 100% | 0%/50%/50% | 28.1 | 1004 | 3/5 |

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
| Qwen4 35B | current | 100% | 100% | 80% | – | 11.5 | 762 | 0/5 |
| GPT-OSS 20B | current | 100% | 100% | 80% | – | 6.8 | 521 | 0/5 |
| Qwen3.5 9B | current | 100% | 100% | 100% | – | 19.6 | 747 | 0/5 |

## tenable-exposure-posture-review-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 80% | – | 18.7 | 810 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 80% | – | 17.4 | 970 | 0/10 |
| GPT-OSS 20B | current | 100% | 100% | 60% | – | 11.8 | 786 | 0/5 |
| Qwen3.5 9B | current | 87% | 40% | 50% | – | 17.6 | 604 | 3/5 |

## triage-incident-cross-platform

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 16.3 | 798 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 18.6 | 1225 | 0/5 |
| GPT-OSS 20B | current | 96% | 0% | 75% | – | 18.4 | 1415 | 1/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |

## triage-incident-cross-platform-rich

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 82% | 100% | 80% | 0%/100%/0% | 30.5 | 1468 | 0/10 |
| Qwen4 35B | current | 98% | 100% | 90% | 0%/100%/0% | 46.2 | 2673 | 0/10 |
| GPT-OSS 20B | current | 65% | 80% | 80% | 0%/80%/20% | 15.2 | 1001 | 0/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |

## Speed & footprint

Median wall-clock to drive **one scenario** end-to-end (multi-step loop against mock tools), across that model's cells, and resident **VRAM** where the endpoint reports it (Ollama `size_vram`).

| Model | median s / scenario | VRAM |
|---|---|---|
| Inkling 2 Mini | 16.3s | – |
| Qwen4 35B | 17.4s | – |
| GPT-OSS 20B | 12.7s | – |
| Qwen3.5 9B | 17.6s | – |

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
