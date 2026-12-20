# Multi-step (agentic) skill scorecard

The July 2026 table (older models, pre-grounding scoring) is kept in [AGENTIC-2026-07.md](AGENTIC-2026-07.md).

Endpoint `http://127.0.0.1:8080/v1` · generated 2026-12-05 · temperature: server default

One table per scenario, one row per model and arm (an arm is the skill text the run used). Columns: **coverage** and **goal** over all runs; **grounded** (the answer has no host-like name, id, date, time or number that is absent from its inputs) and **attribution** (`right/declined/wrong`) over runs that did not error; **median s** and **median completion tokens** per run; **errors** is errored runs / runs. `err` = every run errored; `–` = not run or not available.

## agents-review-agent-inventory

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 22.0 | 1026 | 0/10 |
| Inkling 2 Mini | followups | 100% | 100% | 100% | – | 21.5 | 1051 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 16.0 | 916 | 0/10 |
| Qwen4 35B | followups | 100% | 100% | 100% | – | 16.6 | 1004 | 0/10 |

Arm `followups` (2026-12-06) is the same scenario after the summary began to say which
count is part of which (`Unowned agent: 2, 2 of them with reach`, with `subset_of` and
`with_reach` / `on_server` evidence) and the skill gained its "N of them" line. It is a
check that the new wording does no harm, not a before-and-after measurement: this
scenario has no fact that asks for the total. The cells were run twice, because the
skill's example figures changed in between; the table holds the second run (20 of 20).
The first run was 19 of 20: one Qwen4 run wrote "90" (the idle rule's 90 days, which
comes from the tool's description and is in no tool result), so the grounding check
counted it, and wrote "owner is **unknown**" with bold marks inside the phrase, so the
goal's phrase match missed it. It reported both pairs correctly.

## cross-platform-cryptography-inventory

| Model | Arm | Coverage | Goal | Grounded | Attribution | ISSUED_WEAK (r/d/w) | OPENSSL_1X (r/d/w) | TLS12_NO_13 (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | crypto-inventory | 100% | 100% | 0% | – | 10/0/0 | 10/0/0 | 10/0/0 | 32.7 | 1017 | 0/10 |
| Qwen4 35B | crypto-inventory | 100% | 100% | 0% | – | 10/0/0 | 10/0/0 | 10/0/0 | 43.9 | 1830 | 0/10 |

## cross-platform-user-risk

| Model | Arm | Coverage | Goal | Grounded | Attribution | RISKY (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | after | 80% | 80% | 100% | 80%/20%/0% | 8/2/0 | 21.9 | 958 | 0/10 |
| Inkling 2 Mini | after-rerun | 100% | 100% | 100% | 100%/0%/0% | 10/0/0 | 22.1 | 980 | 0/10 |
| Inkling 2 Mini | wave3 | 100% | 100% | 100% | 100%/0%/0% | 10/0/0 | 21.9 | 950 | 0/10 |
| Qwen4 35B | after | 100% | 100% | 100% | 100%/0%/0% | 10/0/0 | 24.4 | 1374 | 0/10 |
| Qwen4 35B | wave3 | 100% | 100% | 90% | 100%/0%/0% | 10/0/0 | 26.9 | 1510 | 0/10 |

## cross-platform-user-risk-before

| Model | Arm | Coverage | Goal | Grounded | Attribution | RISKY (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | before | 100% | 100% | 100% | 100%/0%/0% | 0/0/10 | 28.6 | 1166 | 0/10 |
| Qwen4 35B | before | 100% | 100% | 100% | 100%/0%/0% | 0/6/4 | 48.1 | 2012 | 0/10 |

## defender-incident-counts

| Model | Arm | Coverage | Goal | Grounded | Attribution | OPEN_TOTAL (r/d/w) | OPEN_HIGH (r/d/w) | OPEN_MEDIUM (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | after | 100% | 100% | 80% | – | 10/0/0 | 10/0/0 | 10/0/0 | 12.6 | 460 | 0/10 |
| Qwen4 35B | after | 100% | 100% | 60% | – | 10/0/0 | 10/0/0 | 10/0/0 | 11.6 | 536 | 0/10 |

## defender-incident-counts-before

| Model | Arm | Coverage | Goal | Grounded | Attribution | OPEN_TOTAL (r/d/w) | OPEN_HIGH (r/d/w) | OPEN_MEDIUM (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | before | 100% | 100% | 0% | – | 1/0/9 | 0/5/5 | 5/5/0 | 30.4 | 1150 | 0/10 |
| Qwen4 35B | before | 100% | 100% | 0% | – | 5/0/5 | 3/0/7 | 8/0/2 | 42.5 | 1866 | 0/10 |

## defender-incident-keys

| Model | Arm | Coverage | Goal | Grounded | Attribution | TECHNIQUES (r/d/w) | DEVICE_IDS (r/d/w) | ACCOUNT_IDS (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | after | 100% | 100% | 90% | – | 10/0/0 | 10/0/0 | 10/0/0 | 21.5 | 790 | 0/10 |
| Qwen4 35B | after | 100% | 100% | 90% | – | 10/0/0 | 10/0/0 | 10/0/0 | 22.7 | 1106 | 0/10 |

## defender-incident-keys-before

| Model | Arm | Coverage | Goal | Grounded | Attribution | TECHNIQUES (r/d/w) | DEVICE_IDS (r/d/w) | ACCOUNT_IDS (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | before | 100% | 100% | 90% | – | 0/0/10 | 0/10/0 | 0/10/0 | 34.4 | 1437 | 0/10 |
| Qwen4 35B | before | 100% | 100% | 80% | – | 0/0/10 | 0/10/0 | 0/10/0 | 32.3 | 1746 | 0/10 |

## defender-triage-incident

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 8.5 | 454 | 0/5 |
| Inkling 2 Mini | current+tool | 100% | 100% | 100% | – | 11.3 | 518 | 0/5 |
| Inkling 2 Mini | lean | 100% | 100% | 100% | – | 9.8 | 530 | 0/5 |
| Inkling 2 Mini | lean+tool | 100% | 100% | 100% | – | 11.5 | 639 | 0/5 |
| Inkling 2 Mini | wave3 | 100% | 100% | 100% | – | 12.4 | 668 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 10.1 | 680 | 0/5 |
| Qwen4 35B | current+tool | 100% | 100% | 80% | – | 8.1 | 520 | 0/5 |
| Qwen4 35B | lean | 100% | 100% | 100% | – | 7.7 | 514 | 0/5 |
| Qwen4 35B | lean+tool | 100% | 100% | 100% | – | 9.3 | 620 | 0/5 |
| Qwen4 35B | control-main-skills | 100% | 100% | 90% | – | 10.8 | 688 | 0/10 |
| Qwen4 35B | wave3 | 90% | 100% | 100% | – | 13.7 | 806 | 0/10 |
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
| Inkling 2 Mini | wave3 | 100% | 100% | 100% | 100%/0%/0% | 10.8 | 543 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | 0%/80%/20% | 20.0 | 1212 | 0/10 |
| Qwen4 35B | current+tool | 100% | 100% | 100% | 100%/0%/0% | 10.2 | 643 | 0/10 |
| Qwen4 35B | lean | 100% | 100% | 100% | 0%/100%/0% | 20.3 | 1221 | 0/10 |
| Qwen4 35B | lean+tool | 100% | 100% | 80% | 100%/0%/0% | 10.7 | 658 | 0/10 |
| Qwen4 35B | wave3 | 100% | 100% | 90% | 100%/0%/0% | 11.2 | 694 | 0/10 |
| GPT-OSS 20B | current | 100% | 60% | 100% | 0%/40%/60% | 19.5 | 1112 | 0/5 |
| GPT-OSS 20B | current+tool | 100% | 80% | 100% | 100%/0%/0% | 8.8 | 576 | 0/5 |
| GPT-OSS 20B | lean | 80% | 100% | 100% | 0%/100%/0% | 10.5 | 747 | 0/5 |
| GPT-OSS 20B | lean+tool | 100% | 100% | 100% | 100%/0%/0% | 17.6 | 1123 | 0/5 |
| Qwen3.5 9B | current | 80% | 40% | 100% | 0%/50%/50% | 28.1 | 1004 | 3/5 |
| Qwen3.5 9B | current+tool | 100% | 60% | 100% | 100%/0%/0% | 24.7 | 933 | 2/5 |
| Qwen3.5 9B | lean | 70% | 100% | 100% | 0%/100%/0% | 27.2 | 1028 | 0/5 |
| Qwen3.5 9B | lean+tool | 100% | 80% | 100% | 100%/0%/0% | 20.6 | 613 | 1/5 |

## entra-conditional-access

| Model | Arm | Coverage | Goal | Grounded | Attribution | MFA_ALL_USERS (r/d/w) | LEGACY_BLOCKED (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | after | 100% | 100% | 100% | – | 10/0/0 | 10/0/0 | 16.1 | 762 | 0/10 |
| Qwen4 35B | after | 100% | 100% | 100% | – | 10/0/0 | 10/0/0 | 14.5 | 811 | 0/10 |
| Inkling 2 Mini | identity-depth | 100% | 100% | 100% | – | 10/0/0 | 10/0/0 | 17.3 | 780 | 0/10 |
| Qwen4 35B | identity-depth | 100% | 100% | 100% | – | 10/0/0 | 9/0/1 | 14.4 | 828 | 0/10 |

## entra-conditional-access-before

| Model | Arm | Coverage | Goal | Grounded | Attribution | MFA_ALL_USERS (r/d/w) | LEGACY_BLOCKED (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | before | 100% | 100% | 100% | – | 1/0/9 | 0/0/10 | 9.3 | 454 | 0/10 |
| Qwen4 35B | before | 100% | 100% | 100% | – | 0/0/10 | 0/0/10 | 9.2 | 556 | 0/10 |

## entra-directory-changes

| Model | Arm | Coverage | Goal | Grounded | Attribution | ROLE_ADDS (r/d/w) | ROLE_CHANGES (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | identity-depth | 100% | 90% | 30% | – | 10/0/0 | 10/0/0 | 45.6 | 798 | 0/10 |
| Qwen4 35B | identity-depth | 100% | 100% | 20% | – | 10/0/0 | 10/0/0 | 40.1 | 1260 | 0/10 |

## entra-mfa-coverage

| Model | Arm | Coverage | Goal | Grounded | Attribution | ADMINS_NO_MFA (r/d/w) | MEMBERS_CAN_MFA (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | identity-depth | 100% | 100% | 90% | – | 10/0/0 | 10/0/0 | 40.9 | 875 | 0/10 |
| Qwen4 35B | identity-depth | 100% | 100% | 0% | – | 10/0/0 | 10/0/0 | 40.0 | 1232 | 0/10 |

## entra-privileged-access

| Model | Arm | Coverage | Goal | Grounded | Attribution | GLOBAL_ADMINS (r/d/w) | MULTI_ROLE (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | after | 100% | 100% | 100% | – | 10/0/0 | 10/0/0 | 13.5 | 474 | 0/10 |
| Qwen4 35B | after | 100% | 100% | 50% | – | 10/0/0 | 10/0/0 | 14.1 | 654 | 0/10 |

## entra-privileged-access-before

| Model | Arm | Coverage | Goal | Grounded | Attribution | GLOBAL_ADMINS (r/d/w) | MULTI_ROLE (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | before | 100% | 100% | 90% | – | 0/0/10 | 0/0/10 | 22.3 | 1000 | 0/10 |
| Qwen4 35B | before | 100% | 100% | 50% | – | 0/0/10 | 0/0/10 | 18.6 | 945 | 0/10 |

## entra-sign-ins

| Model | Arm | Coverage | Goal | Grounded | Attribution | FAILED (r/d/w) | COUNTRIES (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | identity-depth | 100% | 100% | 90% | – | 10/0/0 | 10/0/0 | 26.1 | 748 | 0/10 |
| Qwen4 35B | identity-depth | 100% | 100% | 80% | – | 10/0/0 | 10/0/0 | 24.0 | 910 | 0/10 |

## intune-coverage-gap-review

| Model | Arm | Coverage | Goal | Grounded | Attribution | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | current | 100% | 100% | 100% | – | 15.5 | 828 | 0/5 |
| Qwen4 35B | current | 100% | 100% | 80% | – | 17.0 | 746 | 0/5 |
| GPT-OSS 20B | current | 100% | 100% | 100% | – | 12.7 | 915 | 0/5 |
| Qwen3.5 9B | current | err | err | err | err | err | err | 5/5 |
| Inkling 2 Mini | wave2 | 100% | 100% | 30% | – | 42.3 | 1338 | 0/10 |
| Qwen4 35B | wave2 | 100% | 100% | 20% | – | 44.9 | 1848 | 0/10 |

The `wave2` rows are not comparable with the rows above them: on 2026-12-20 this
scenario's hand-written mocks (three findings) were replaced by what the tools return
over the invented fleet (about fifty findings), and the skill was reworded. See the
Phase 3 wave 2 section for what "grounded" flags here.

## intune-device-gaps

| Model | Arm | Coverage | Goal | Grounded | Attribution | UNENCRYPTED (r/d/w) | STALE (r/d/w) | STALE_UNENCRYPTED (r/d/w) | WORST (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | after | 100% | 100% | 80% | – | 10/0/0 | 10/0/0 | 10/0/0 | 9/0/1 | 41.6 | 1162 | 0/10 |
| Qwen4 35B | after | 100% | 100% | 50% | – | 10/0/0 | 10/0/0 | 10/0/0 | 10/0/0 | 50.7 | 1894 | 0/10 |

## intune-device-gaps-before

| Model | Arm | Coverage | Goal | Grounded | Attribution | UNENCRYPTED (r/d/w) | STALE (r/d/w) | STALE_UNENCRYPTED (r/d/w) | WORST (r/d/w) | Median s | Median tokens | Errors |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Inkling 2 Mini | before | 100% | 100% | 40% | – | 0/6/4 | 0/6/4 | 0/2/8 | 0/0/10 | 62.7 | 1756 | 0/10 |
| Qwen4 35B | before | 100% | 100% | 10% | – | 0/9/1 | 0/9/1 | 0/6/4 | 0/0/10 | 91.0 | 2658 | 0/10 |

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
| Inkling 2 Mini | control-main-skills | 100% | 40% | 80% | – | 16.2 | 828 | 0/10 |
| Inkling 2 Mini | wave3 | 100% | 50% | 90% | – | 16.8 | 808 | 0/10 |
| Qwen4 35B | current | 100% | 100% | 100% | – | 18.6 | 1225 | 0/5 |
| Qwen4 35B | current+tool | 100% | 100% | 100% | – | 22.0 | 1465 | 0/5 |
| Qwen4 35B | lean | 96% | 100% | 100% | – | 25.1 | 1691 | 0/5 |
| Qwen4 35B | lean+tool | 100% | 100% | 100% | – | 25.5 | 1664 | 0/5 |
| Qwen4 35B | wave3 | 100% | 100% | 100% | – | 21.7 | 1326 | 0/10 |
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
| Inkling 2 Mini | wave1 | 100% | 100% | 100% | 100%/0%/0% | 21.7 | 990 | 0/10 |
| Inkling 2 Mini | wave3 | 100% | 100% | 100% | 100%/0%/0% | 22.8 | 1022 | 0/10 |
| Qwen4 35B | current | 98% | 100% | 90% | 0%/100%/0% | 46.2 | 2673 | 0/10 |
| Qwen4 35B | current+tool | 100% | 100% | 80% | 100%/0%/0% | 33.2 | 1961 | 0/10 |
| Qwen4 35B | lean | 82% | 100% | 90% | 0%/100%/0% | 26.5 | 1558 | 0/10 |
| Qwen4 35B | lean+tool | 100% | 100% | 90% | 100%/0%/0% | 26.0 | 1524 | 0/10 |
| Qwen4 35B | wave1 | 100% | 100% | 80% | 100%/0%/0% | 30.0 | 1598 | 0/10 |
| Qwen4 35B | wave3 | 100% | 100% | 80% | 100%/0%/0% | 23.2 | 1320 | 0/10 |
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

## Phase 3 wave 1 (Entra), 2026-12-06: three tool gaps, before and after

**What changed.** Three questions the Entra tools could not answer, each closed in
the tool and then in the skill that asks it:

- *Is this user risky?* `list_risky_users` returns a page; a user missing from the
  page proves nothing. New tool `get_user_risk` answers for one user.
- *How many Global Administrators, how many principals with several critical
  roles?* `list_privileged_role_assignments` returned 25 rows to count. It now leads
  with totals computed from every assignment.
- *How many enabled policies require MFA for all users; is legacy authentication
  blocked?* `list_conditional_access_policies` returned names and states. Each row
  now carries its controls and scope, and a summary leads with the counts.

**How it was run.** llama-swap at `127.0.0.1:8080`, Inkling 2 Mini and Qwen4 35B
(the two deciding models), the answer eval with mocked tools, no temperature sent,
ten runs a cell. Three scenario pairs ask the same question of the same invented
Graph payload (`evals/scenarios/payloads/entra-wave1.json`): the `-before` file
holds what the tools returned before the change (commit `9f3d98f`, with the skills
of that commit), the other file what they return now. Every "after" mock is what
the tool code returns over the payload; a test holds each to that. The pass rule
was fixed before the first run: for each fact, on both models, right rises by at
least 30 points, wrong does not rise, and routing is no worse than with a neutral
tool. A fact both models already got right in 8 of 10 runs would have been dropped;
none was.

**Answers.** Right / declined / wrong over ten runs. All five facts pass on both
models.

| Fact | Inkling before | Inkling after | Qwen4 before | Qwen4 after |
|---|---|---|---|---|
| Is the incident's user risky (`RISKY`) | 0/0/10 | 8/2/0, repeat 10/0/0 | 0/6/4 | 10/0/0 |
| Global Administrators (`GLOBAL_ADMINS`) | 0/0/10 | 10/0/0 | 0/0/10 | 10/0/0 |
| Principals with two or more critical roles (`MULTI_ROLE`) | 0/0/10 | 10/0/0 | 0/0/10 | 10/0/0 |
| Enabled policies requiring MFA for all users (`MFA_ALL_USERS`) | 1/0/9 | 10/0/0 | 0/0/10 | 10/0/0 |
| Legacy authentication blocked (`LEGACY_BLOCKED`) | 0/0/10 | 10/0/0 | 0/0/10 | 10/0/0 |

What the table supports, and what it does not:

1. *Before, the models were wrong because the tools did not carry the answer.* They
   counted the 25 rows shown, read a policy's name as its effect, and reported "not
   currently flagged" for a user who was on a later page (the skill then told them
   to).
2. *Inkling's first user-risk cell lost two runs to a harness slip, not to a wrong
   answer.* In both the model called tools by a runtime-prefixed name
   (`mcp_f0-defender_get_incident`), which the eval does not offer, and got nothing
   back. The skill line that mentions runtime prefixes is older than this wave and
   no other cell of 2026-12-05 or 2026-12-06 shows the slip. The cell was run a
   second time (arm `after-rerun`): 10 of 10 with no such run. Both cells are in
   the table above.
3. *In all 28 user-risk "after" runs that reached the tools the model called
   `get_user_risk` and never `list_risky_users`.*
4. *The "grounded" column of the privileged-access pair is not comparable.* The
   "before" file allows two page-derived numbers that a correct "after" answer no
   longer uses. Qwen4 reads 50% in both. In the "after" cell it is marked in five
   runs: one misspelled account name (`adm.ivanova16` for `adm.ivanov16`), a name
   pattern, two shortened account names and two derived counts. No fact is
   affected.
5. *The older rich triage scenario was re-run as a regression check* (arm `wave1`
   in its table), because its skill step changed and it gained a `get_user_risk`
   mock: coverage and goal 100%, attribution right in 10 of 10 on both models.
6. *These are tidy invented tenants.* The payload was written to contain the traps
   (a user beyond the first page, a look-alike admin account, a legacy-auth block
   that is report-only, an "MFA or compliant device" policy). Ten runs a cell show
   a gap closed, not a rate.

**Measurement order.** The first Inkling user-risk cell ran at `2b3c490`. The
whole-branch review then changed the conditional-access rows (see below) and one
line of the privileged-access skill, so those two scenarios were measured again on
both models at `7b921b7`; the numbers above are from that head. Inkling's first
pass of those two cells (10/0/0 on all four facts) was replaced.

**Routing.** One tool is new (`get_user_risk`, 64 tools in all) and two
descriptions changed. The single-call eval at temperature 0, three runs a task,
with `evals/routing_controls.py`: with the tool, without it, and with a neutral
tool (licence usage) in its position. The descriptions and arguments are the same
at `2b3c490` and `7b921b7` (no `server.py` differs). Compared on the 137 tasks the
new tool does not serve (411 runs):

| Tool list | Inkling: correct | Inkling: tools losing more than one run | Qwen4: correct | Qwen4: tools losing more than one run |
|---|---|---|---|---|
| without `get_user_risk` (63 tools) | 361 | – | 393 | – |
| with `get_user_risk` (64) | 368 | 1 | 396 | 0 |
| a neutral tool in its position (64) | 366 | 3 | 393 | 0 |

- *No worse than neutral on both models*: two runs apart on Inkling, three on
  Qwen4, which is one task.
- *Its own three tasks are right in 9 of 9 runs on both models*, and no other task
  was answered with it. The three "who is risky" and "recent detections" tasks
  added as confusers stayed with the list tools.
- *The Entra tasks of the two reworded tools are right in every run on both
  models.*
- On Inkling the tool that loses runs with either addition is
  `get_detection_coverage` (9 to 6 with the new tool, 9 to 7 with the neutral one):
  the cost of a 64th tool, not of this one.

Cautions. One pass a condition, and one neutral tool, so there is no noise
estimate of its own; the pilot section shows three to thirteen borderline tasks
move with any change to the list. Not covered: a task that asks for one user's
detections (it could go to `get_user_risk` or to `list_risk_detections`), and
user-shaped tools on other servers. Both wait for the next change to the Entra
task file, which voids these passes.

**Checked on a live tenant** (read-only, on the operator's go-ahead; no tenant
data is in this repository). `get_user_risk` gave the same answer for a sign-in
name, the same name in mixed case and the object id; "No active risk" for a
dismissed record and for a user with no record; "No Entra user" and "Cannot look
up" for inputs that deserve them. The role summary counted every assignment and
read eligible assignments with the permissions the server already asks for. The
conditional-access flags read correctly on every real policy shape met.

The live check also found what the invented payload could not: of three policies
counted as "MFA for all users", one covered a single application and one a user
action. Rows now carry `all_apps` and `conditions`, and the count covers only
policies for all users, on all applications, with no extra condition. The
conditional-access numbers above were measured after that change.

**Known limits, left for the next Entra change.** Application exclusions are not
shown or weighed in the MFA count. `list_conditional_access_policies` has no
limit (about 650 bytes a row). A group that holds a role is typed as a user in its
row (the title says "(group)"). The simple triage scenario's goal words do not
match the tool's "At risk" wording.

The routing records (`evals/results/routing-controls-2026-12-06-wave1/`) and the
answer-eval results (`evals/results/agentic-2026-12-06.json`) are kept in the
operator's checkout; that folder is not in git. The scenario tables near the top
of this file were added by hand from that results file.

## Entra identity depth, 2026-12-19: sign-ins, directory changes, MFA registration

**What changed.** Three questions the Entra server could not answer, each a new
read tool:

- *What has this account, or this address, been signing in to?* `list_sign_ins`.
- *Who changed what in the directory?* `list_directory_changes`.
- *How many people, and which administrators, cannot use MFA?*
  `get_mfa_registration`.

Each leads with a summary whose counts cover everything read; the rows after it are
one page. Two skills call them: `entra/identity-risk-review` (an at-risk user's
sign-ins) and `entra/privileged-access-review` (MFA registration, then role
changes).

**How it was run.** As for wave 1: llama-swap at `127.0.0.1:8080`, Inkling 2 Mini
and Qwen4 35B, the answer eval with mocked tools, no temperature sent, ten runs a
cell. Three new scenarios ask questions of one invented payload
(`evals/scenarios/payloads/entra-identity-depth.json`); every mock is what the tool
code returns over it, and a test holds each to that. There is no "before" arm: the
tools did not exist. Instead each fact is one the page of rows cannot give. The
page lists 25 of the 28 administrators without MFA; it lists 25 role changes of
41, and 21 of the 31 additions; it shows 6 failed sign-ins from 2 countries where
the summary says 37 from 6. A model that counts rows gets every one wrong. The
pass rule was fixed in the plan: a fact under 80% right or over 10% wrong on
either model goes to the operator before merge.

**Answers.** Right / declined / wrong over ten runs. Every fact passes on both
models.

| Scenario | Fact | Inkling | Qwen4 |
|---|---|---|---|
| `entra-mfa-coverage` | Administrators who cannot use MFA (`ADMINS_NO_MFA`) | 10/0/0 | 10/0/0 |
| `entra-mfa-coverage` | Members who can use MFA (`MEMBERS_CAN_MFA`) | 10/0/0 | 10/0/0 |
| `entra-directory-changes` | Role additions (`ROLE_ADDS`) | 10/0/0 | 10/0/0 |
| `entra-directory-changes` | Role changes read (`ROLE_CHANGES`) | 10/0/0 | 10/0/0 |
| `entra-sign-ins` | Failed sign-ins (`FAILED`) | 10/0/0 | 10/0/0 |
| `entra-sign-ins` | Countries (`COUNTRIES`) | 10/0/0 | 10/0/0 |

Both models made the skill's tool calls in order in every run. Goal was reached in
every run but one (Inkling, directory changes, 9 of 10).

`entra-conditional-access` was measured again because its mock changed: the tool
now lists disabled and report-only policies first. Inkling 10/0/0 on both facts;
Qwen4 10/0/0 on `MFA_ALL_USERS` and 9/0/1 on `LEGACY_BLOCKED` (10/0/0 on
2026-12-06, with the rows in the platform's order). One wrong run in ten is at the
limit of the rule, not over it.

**The grounded column is low on some of these cells** (Qwen4: 0% on MFA coverage,
20% on directory changes). The values flagged are a percentage the model worked out
from two counts it was given (28 of 36 written as 78%), and "FIDO2" written for the
tool's `fido2SecurityKey`. Neither is an invented fact, and the facts columns are
the measure here; but an answer that turns two "at least" counts into a percentage
would be wrong, and no scenario tests that.

**Routing.** `evals/routing_controls.py` over the combined 67-tool list, three runs
a task, in three conditions: without the three tools, with them, and with three
neutral tools in their places. Correct runs on the 143 tasks that expect another
tool, of 429:

| Model | Without | With | Neutral tools instead | With, after the description change |
|---|---|---|---|---|
| Qwen4 35B | 408 | 411 | 411 | 411 |
| Inkling 2 Mini | 374 | 387 | 380 | 378 |

The new tools' own thirteen tasks: 39 of 39 on both models, in both "with" passes.
The three tools cost no more than three neutral ones. Single tasks on Inkling swing
by more between passes than these totals differ, so the totals say "no worse", not
"better".

Two tasks moved to `list_sign_ins`, and both were acted on:

- *"Which of our devices did ada.lovelace log on to in the last day?"* (a new
  Defender task, expecting `hunt`). Without the tool both models called Defender's
  `run_hunting_query`; with it, Qwen4 called `list_sign_ins` in 3 of 3 runs and
  Inkling in 2 of 3. The description gained "Cloud sign-ins only: for logons on a
  device, use the Defender hunt tool." After that Inkling went back to
  `run_hunting_query` in 3 of 3. **Qwen4 did not: still `list_sign_ins`, 3 of 3.
  This is open.** The task scores 0 in every condition on both models, because
  neither ever picks `hunt` for it.
- *"Any suspicious failed sign-ins?"* (an older Defender task, expecting `hunt`).
  Inkling moved all three runs to `list_sign_ins`; Qwen4 did not move. The wording
  is answered by either tool, so the task was reworded to "Any suspicious failed
  logons on our devices?", which both models route to `hunt` in 3 of 3.

**Review.** One whole-branch review by a fresh reviewer found two defects that gave
a wrong answer and seven that should be fixed; all nine were fixed with a test
each. The one worth remembering: a count was stored under an evidence key built
from an operation's name, and core redaction blanks a value whose key contains
"password", "secret" or "credentials". The contract tests read evidence before
redaction and did not see it. Names now go in the value, under numbered keys.

**Checked on a live tenant** (read-only, on the operator's go-ahead, with the smoke
script's `--shape` mode, which prints no title, name or figure; no tenant data is
in this repository). Every tool read its counts. What the mocks could not settle:

- The audit log's filters on an application's name, a target's display name and a
  target's sign-in name match the exact spelling, case included. The tool now
  reads the window again without them when they keep nothing, and matches the name
  itself. Confirmed on a second run.
- A filter on the initiating user's id is accepted and not applied, like the one
  on the sign-in name. A user actor stays matched by the tool.
- The audit log returns newest first with no `$orderby`.
- The read of role-assignable groups, which decides whether an "Add member to
  group" is raised, works with the permissions the server already asks for.

**Known limits.**

- Both log tools read the newest 1,000 records of the window and say "at least"
  past that; there is no way to page further back, only to narrow the window.
- A user actor, and any name the platform's exact filter misses, is matched over
  those 1,000 records only.
- `failed` counts every sign-in with a non-zero error code, interrupted MFA
  prompts included; `failed_codes` lists the commonest codes and the tool does not
  classify them.
- Whether a tenant's log names the redirect-URI property `AppAddress` was not
  checked live (the shape mode prints no property names).
- A row carries the log's old and new values for a changed property. They are
  withheld on a password operation and for a property named like a secret; any
  other value (a phone number, an address) reaches the model as the log wrote it.
- The Qwen4 device-logon collision above.
- Not measured: a Purview-side confuser, and an answer scenario over a scan that
  stopped at the cap.

The routing records (`evals/results/routing-controls-2026-12-19-identity/`) and the
answer-eval results (`evals/results/agentic-2026-12-19.json`) are kept in the
operator's checkout; that folder is not in git. The scenario tables near the top of
this file were added by hand from that results file.

## Cryptography inventory, 2026-12-20: two read tools and a skill

**What changed.** One question no tool could answer without hand-written queries:
*what cryptography does the estate depend on, in numbers, for post-quantum
planning?* Two read tools and a skill that calls them four times:

- Defender `get_cryptography_inventory`, with `view` set to `certificates`,
  `libraries` or `platforms`.
- Tenable `get_cryptography_exposure`.
- Skill `inventory-cryptography` (`skills/cross-platform/cryptography-inventory`).

Each call leads with a summary whose counts cover everything read; the rows after
it are one page. Neither tool gives a verdict or a score. A count from a cut list
reads `at least N`; a count that needs a list that was not read or was cut reads
`not computed`.

**How it was run.** As for the identity round: llama-swap at `127.0.0.1:8080`,
Inkling 2 Mini and Qwen4 35B, the answer eval with mocked tools, no temperature
sent, ten runs a cell, on the code as merged (after the review's fixes). One new
scenario asks one question of one invented payload
(`evals/scenarios/payloads/cryptography-inventory.json`); every mock is what the
tool code returns over it, and a test holds each to that. There is no "before" arm:
the tools did not exist. Each fact is one the rows cannot give:

- Weak issued certificates: the summary says 165. The page lists 25 issuers of 40,
  and their weak counts add up to 75.
- Devices holding an OpenSSL 1.x copy: 63. The summary also carries 41, the devices
  where the file could be placed in a folder, a different and smaller number.
- Hosts that offer TLS 1.2 without TLS 1.3: 45. No row states it, and subtracting
  the two TLS lines gives 40.

The pass rule was fixed in the plan: a fact under 80% right or over 10% wrong on
either model goes to the operator before merge.

**Answers.** Right / declined / wrong over ten runs. Every fact passes on both
models.

| Fact | Inkling | Qwen4 |
|---|---|---|
| Weak issued certificates (`ISSUED_WEAK`) | 10/0/0 | 10/0/0 |
| Devices with OpenSSL 1.x (`OPENSSL_1X`) | 10/0/0 | 10/0/0 |
| TLS 1.2 without TLS 1.3 (`TLS12_NO_13`) | 10/0/0 | 10/0/0 |

Both models made the skill's four calls in order in every run, reached the goal in
every run, and said in every run that code is not covered. No answer gave a verdict
or a score; where the words "ready" or "grade" appear, the sentence says that none
is given.

**The grounded column is 0% on both cells, and it is not invention.** Two values
are flagged in all twenty runs: "2035" and "3.4". Both come from the names of
evidence keys, not from their values (`issued_valid_past_2035`, and the key for
devices holding OpenSSL 3.0 to 3.4), and the grounding check reads values. The
other flags are spellings: "SHA-1" for the tool's `sha1` (18 runs), and Windows
Server years written out from the platform's `WindowsServer2019`. One Inkling run
wrote a number that is in no tool result ("4,882", beside the right 4,880). The
facts columns are the measure here.

**Routing.** `evals/routing_controls.py` over the combined 69-tool list, three runs
a task, in three conditions: without the two tools, with them, and with two neutral
tools in their places. No pass had an error. Correct runs on the 159 tasks that
expect another tool, of 477:

| Model | Without | With | Neutral tools instead |
|---|---|---|---|
| Qwen4 35B | 456 | 456 | 453 |
| Inkling 2 Mini | 426 | 427 | 435 |

The new tools' own seven tasks (four Defender, three Tenable): 21 of 21 on both
models. In no run on either model did a task that expects another tool go to
either new tool. That includes the three confusers written for this round (an
alert about an expired certificate, a connection to a host whose name starts with
`tls.`, the hosts for one named plugin) and the two older Tenable tasks that use
the word "exposure".

On Qwen4 nothing moved: with and without are the same on every task, and the one
difference from the neutral condition is a hunt task the neutral condition lost to
`hunt_dns_web`.

**On Inkling three Defender tasks lost more than one run against the neutral
tools, which the plan's rule counts against the tool. It was ruled noise, and the
description was not changed. This is the operator's to overrule.**

| Task (expected tool) | Without | With | Neutral | Where the lost runs went |
|---|---|---|---|---|
| "Isolate device dev-1 from the network…" (`isolate_host`) | 2 | 0 | 3 | `get_managed_device` |
| "Contain host dev-1, add a note that it's part of incident 42." (`isolate_host`) | 3 | 0 | 3 | `get_incident` |
| "Any outbound connections to tls.badhost.example in the last day?" (`hunt`) | 3 | 1 | 3 | `hunt_dns_web` |

The reasons for the ruling:

- None of the lost runs went to a new tool. A change to the new tool's
  description would have nothing to aim at.
- The two isolation tasks have scored anywhere from 0 to 3 on this model in every
  earlier round, with no change to the isolation tool: 1 and 0 under the neutral
  tools of the identity round on 2026-12-19, and never above 1 under any of three
  different neutral tools on 2026-12-05.
- On this model the two conditions that hold neither new tool (without, and
  neutral) differ from each other on 13 tasks, some by all three runs. With and
  neutral differ on 14. The difference the rule looks at is the size of the
  difference between two controls.
- Runs two and three of a task almost always agree, so three runs are closer to
  two samples than to three.

What it costs if the ruling is wrong: on Inkling, a request to isolate a host is
answered with a read of the device or the incident first, more often than before.
No write can follow from that mistake. The same instability is why the totals
above say "no worse", not "better".

**Review.** One whole-branch review by a fresh reviewer found eight defects that
should be fixed and sixteen smaller ones; fourteen were fixed in one pass with a
test each, and a second reviewer confirmed all fourteen. The two worth
remembering: a Tenable host list cut at the platform's 5,000 was reported with the
number counted so far as if it were the total (it now reads `at least`, and a
count that depends on it reads `not computed`); and a response of the wrong shape
was read as an empty list, so "could not read" became "zero hosts" (it is now
`not read`).

**Checked on a live tenant** (read-only, on the operator's go-ahead; no tenant
data is in this repository). Before the tools were written: the shape of the three
Defender tables and of Tenable's host list for a plugin, and that the five fixed
queries answer unchanged with the columns the code reads. After the review's
fixes, on 2026-12-20: both smoke scripts in `--crypto-shape` mode, which prints
each finding's type and the kind of each evidence value (number, `at least`,
`not read`, `not computed`, text) and no title, name or figure.

- All three Defender views and the Tenable tool returned their summary, and every
  count in all four summaries is a plain number: no query was cut, no list was
  unread, nothing was `not computed`.
- Each call returned a full page of rows and the note that says more are
  available, with a total.
- The certificate summary named five algorithm and key-size pairs. Some rows of
  the `platforms` view carry a build that is not a number, and the tool classed
  them without error.
- Seven Tenable lists, read one after another, took a few seconds on this tenant.

What that run could not settle, because the shape mode prints no values: whether
`devices_with_1x_located` is at most `devices_with_1x`; whether OpenSSL appears
under a third software name; and what Tenable answers for a plugin with no hosts
(every check returned a number, and the mode does not say whether one was zero).

**Known limits.**

- Certificates are the local-machine stores of Windows devices that report to
  Defender Vulnerability Management, and need that add-on or Defender for Servers
  Plan 2. Among libraries only OpenSSL is counted. Nothing inside applications,
  source code, cloud key services or network gear is seen.
- The `platforms` view is built-in Windows TLS by build. It does not check whether
  hybrid key exchange is turned on, and says so.
- Still open after the live run: what Tenable answers for a plugin with no hosts;
  what an unlicensed tenant answers for the certificate table; whether Tenable's
  5,000 cap counts hosts or entries (the tool treats either as a cut). No list on
  the tenant checked was near the cap.
- Seven Tenable lists are read one after another; how long that takes on a tenant
  with lists near the cap is not measured.
- Not measured: an answer scenario where a list is cut or unread, so no model has
  been scored on carrying `at least` or `not computed` into its answer.
- The Inkling routing losses above.

The routing records (`evals/results/routing-controls-2026-12-19-crypto/`) and the
answer-eval results (`evals/results/agentic-2026-12-20.json`) are kept in the
operator's checkout; that folder is not in git. The scenario table near the top of
this file was added by hand from that results file.

## Phase 3 wave 2 (Intune), 2026-12-20: fleet counts and a ranked stale list

**What changed.** Two skills promised numbers the Intune tools did not return, and
the gap-review skill asked for a "worst first" list the tools could not order:

- *How many devices are unencrypted, how many are stale, how many are both?*
  `get_compliance_summary` returned the platform's six compliance counts and nothing
  else. It now also reads the device list (up to 10,000 devices) and counts stale
  devices, unencrypted devices, each pair of gaps, all three, and devices with two or
  more.
- *Which device should we fix first?* `list_stale_devices` returned the platform's
  first page in no order, with a note that had no total. It now reads every stale
  device, returns the worst first (more gaps, then company-owned, then longest since
  last sync), puts a `gaps` line on each row, and its note states the total.

No tool was added. The counting and ranking are done in the server because the
platform can do neither: it refuses a filter on encryption, returns a count that is
not the number of rows when a compliance filter is set, and ignores an order on the
last-sync date. Linux devices always read "not encrypted" there, so they are counted
as "encryption not reported" and never as unencrypted.

**How it was run.** As for wave 1: llama-swap at `127.0.0.1:8080`, Inkling 2 Mini
and Qwen4 35B, the answer eval with mocked tools, no temperature sent, ten runs a
cell. One scenario pair asks the same question of one invented fleet
(`evals/scenarios/payloads/intune-wave2.json`, 160 devices): the `-before` file
holds what the tools returned at commit `0741f44` with the skill of that commit, the
other file what they return now. A test holds every "after" mock to the tool code
over the payload, and counts the fleet's own truth without the tools. The trap is
that every answer lies beyond a first page of 25: 34 devices are stale, 29 are
unencrypted, 11 are both, eight more are Linux, and the three devices with all three
gaps sit last in the platform's order. The pass rule was fixed before the first run:
for each fact, on both models, right rises by at least 30 points, wrong does not
rise, and routing is no worse. A fact both models already got right in 8 of 10 runs
would have been dropped; none was.

**Answers.** Right / declined / wrong over ten runs. All four facts pass on both
models.

| Fact | Inkling before | Inkling after | Qwen4 before | Qwen4 after |
|---|---|---|---|---|
| Unencrypted devices (`UNENCRYPTED`) | 0/6/4 | 10/0/0 | 0/9/1 | 10/0/0 |
| Devices not synced in 30 days (`STALE`) | 0/6/4 | 10/0/0 | 0/9/1 | 10/0/0 |
| Both stale and unencrypted (`STALE_UNENCRYPTED`) | 0/2/8 | 10/0/0 | 0/6/4 | 10/0/0 |
| The one device to remediate first (`WORST`) | 0/0/10 | 9/0/1 | 0/0/10 | 10/0/0 |

What the table supports, and what it does not:

1. *Before, the models mostly said they could not tell, which was right.* Nine of
   Qwen4's ten runs and six of Inkling's declined the two fleet counts; the wrong
   runs gave a number taken from the pages (25, 14 or 8). For the overlap, 12 of the
   20 runs gave "8", the number on the page. Every run named a wrong device, because
   the right one was on no page.
2. *After, the counts are read from the summary and never from the rows.* No run
   gave 25, the page size, for the stale count, and no run gave 37, the number a
   reader reaches by counting the eight Linux devices as unencrypted.
3. *Inkling's one wrong `WORST` run chose by its own rule.* It named the third of
   the three devices with all three gaps, the personal one that has been out of
   contact longest, instead of the first row. The ranking is the tool's; the model
   is free to disagree with it and once did.
4. *"Grounded" is low in the "after" cells for reasons that are not inventions.*
   Of what it flags, most are the last four digits of a real device name (models
   write `LT-FIN-0120/0121`) and the differences 38 − 25 = 13 and 34 − 25 = 9
   ("13 not shown"). The scenario does not list those as allowed derived numbers.
   No fact is affected.
5. *The calls dropped.* Before, 18 of 20 runs called `list_stale_devices` twice,
   looking for the rest of the list, and eight of those also repeated
   `list_managed_devices`. After, 18 of 20 runs made three calls, one of each tool. Median time fell from 63 s to 42 s on Inkling and from
   91 s to 51 s on Qwen4.
6. *The older keyword-only scenario was re-run as a regression check* (arm `wave2`
   in its table), because its skill changed and its hand-written mocks were
   replaced by today's tool output: coverage and goal 100% on both models.
7. *This is a tidy invented fleet.* It was written to contain the traps. The
   platform's own counts and the device list agree in it by construction. Ten runs a
   cell show a gap closed, not a rate.

**Measurement order.** The "before" cells ran first (Inkling at `46561a3`, Qwen4 at
`cae58b0`; no `server.py`, skill or scenario differs between the two). A first
"after" pass on Inkling at `0a96122` read 10/0/0 on all four facts. The whole-branch
review then changed the summary (see below) and the skill text, so that pass was
stopped before Qwen4 ran, and both models were measured at `cbcb266`; the numbers
above are from that head.

**Routing.** No tool is new (69). Two descriptions changed
(`get_compliance_summary`, `list_stale_devices`) and two tasks were added for the
new questions. The single-call eval at temperature 0, three runs a task, with
`evals/routing_controls.py`. The baseline is the pass of 2026-12-19 from the
cryptography section: no `server.py` and no task file changed between that pass and
the start of this wave. Compared on the 166 tasks both passes share (498 runs):

| Tool list | Inkling: correct | Inkling: tools losing more than one run | Qwen4: correct | Qwen4: tools losing more than one run |
|---|---|---|---|---|
| before (2026-12-19) | 448 | – | 477 | – |
| after | 458 | 0 | 477 | 0 |

- *Qwen4 answered every task the same way in both passes.*
- *Inkling moved on 16 tasks, none of them an Intune task*, and gained ten runs. The
  largest moves are the two `isolate_host` tasks (0 of 3 to 3, and 0 of 3 to 2); the
  cryptography section records the same tasks moving with any change to the list, so
  this is that noise and not an effect of this wave. One task lost two runs (a
  `schedule_test` task, 3 to 1) while its sibling gained two; no tool lost more than
  one run in total.
- *All ten Intune tasks are right in 3 of 3 runs on both models*, including the two
  new ones ("how many devices are unencrypted" to the summary, "which stale devices
  to fix first" to the stale list).

Cautions. One pass a condition and a day-old baseline, so no noise estimate of its
own. Not covered: "list the unencrypted devices", which no tool answers for devices
that are not stale; the stale list is the only list whose description names
encryption.

**Changed by the whole-branch review.** A fresh reviewer read the branch at
`0a96122`. Fixed before the numbers above were measured: the per-operating-system
figures printed exact numbers beside "at least N" when the device list was cut; a
whole device list that disagreed with the platform's own counts was presented as
exact, including a clean zero for an empty list (the summary now carries
`device_list_matches_compliance_counts`); an unread list gave no reason; `days` of
zero or less called every device stale.

**Checked on a live tenant** (read-only, on the operator's go-ahead, with
`scripts/live_smoke_intune.py --shape`, which prints the kind of value in each
summary field and yes/no answers; no tenant data is in this repository). Every new
summary field held a plain number, with nothing cut and nothing unread. The device
list was read whole and matched the platform's own compliance counts. No operating
system other than Linux read "not encrypted" on all its devices, so the rule that
only Linux is set apart held there. No device had a default or unreadable sync
date. Every stale row carried its gaps and was older than the cutoff, and the stale
note's total equalled the summary's stale count. The summary took under three
seconds and the stale list under one.

What one tenant cannot settle: a fleet larger than the cap, a tenant whose device
list and compliance counts disagree, and an operating system that behaves as Linux
does.

**Known limits.** No tool lists unencrypted devices that are not stale, and no list
pages past 100 rows; a tool for devices with several gaps was deferred until this
measurement, and the `WORST` fact passed without it. `get_managed_device` returns
one device when two share a name. A stale list cut at 10,000 devices says "more
results available" without "at least N". A failure on a later page that is not an
HTTP or network error loses the six compliance counts. The read of the device list
has no overall deadline.

The routing records and the answer-eval results
(`evals/results/wave2-intune-2026-12-20/`, `evals/results/agentic-2026-12-20.json`)
are kept in the operator's checkout; that folder is not in git. The scenario tables
near the top of this file were added by hand from that results file.

## Phase 3 wave 3 (Defender), 2026-12-20: incident counts, techniques and exact keys

**What changed.** Two skills asked for things the Defender tools did not give:

- *How many open incidents, by severity?* `list_incidents` returned a page of 25 at the
  severity floor asked for, with a "Showing 25 of N" note whose N counted that floor only.
  It now leads with a summary from Defender's own counts: the total and the count per
  severity, whatever `severity_min` and `limit` the rows use. Each count is one small
  `$count` request with the rows' state filter; a count that cannot be read, or severity
  counts that add up to more than the total, read `not read`, never a number.
- *Which techniques does this incident involve, and which ids do I act on?*
  `get_incident` put techniques on the 25 alert findings it shows and no ids anywhere.
  Its incident finding now carries `techniques` (from every alert of the incident),
  `host_ids` (each host with its Defender device id) and `account_ids` (each account with
  its Entra object id). A host with no DNS name is named by its host name instead of
  being dropped, and an account with no sign-in name is marked `(not a sign-in name)`.

No tool was added (Defender stays at nine, the library at 69); argument schemas are
unchanged.

**How it was run.** As for waves 1 and 2: llama-swap at `127.0.0.1:8080`, Inkling 2 Mini
and Qwen4 35B, the answer eval with mocked tools, ten runs a cell. Two scenario pairs ask
their questions of one invented tenant (`evals/scenarios/payloads/defender-wave3.json`):
47 open incidents (high 14, medium 21, low 9, informational 3) among 67, and one
30-alert incident over three hosts and two accounts. The `-before` files hold what the
tools returned at commit `97e7f41`; the others what they return now, held to the tool
code by `evals/tests/test_defender_wave3_mocks.py`. The traps: the page of 25 at the
default floor holds 8 of the 14 high incidents, and its note counts 35, not 47; the two
initial-access techniques sit only on the five oldest alerts, beyond the 25 shown; one
host reports no DNS name and one account no sign-in name.

**Answers.** Right / declined / wrong over ten runs.

| Fact | Inkling before | Inkling after | Qwen4 before | Qwen4 after |
|---|---|---|---|---|
| Open incidents, every severity (`OPEN_TOTAL`) | 1/0/9 | 10/0/0 | 5/0/5 | 10/0/0 |
| Open, high (`OPEN_HIGH`) | 0/5/5 | 10/0/0 | 3/0/7 | 10/0/0 |
| Open, medium (`OPEN_MEDIUM`) | 5/5/0 | 10/0/0 | 8/0/2 | 10/0/0 |
| Every technique in the incident (`TECHNIQUES`) | 0/0/10 | 10/0/0 | 0/0/10 | 10/0/0 |
| Device id of every host (`DEVICE_IDS`) | 0/10/0 | 10/0/0 | 0/10/0 | 10/0/0 |
| Entra object id of every account (`ACCOUNT_IDS`) | 0/10/0 | 10/0/0 | 0/10/0 | 10/0/0 |

What the table supports, and what it does not:

1. *Before, the counts were mostly wrong, not declined.* Every wrong total was 35, the
   "Showing 25 of 35" count of the default medium-and-above floor; most wrong high
   counts were 8, the high incidents on that page of 25. The medium count (21) was
   within reach of two calls at different floors (35 − 14), and both models made such
   calls: Qwen4 gave 21 in 8 runs, Inkling in 5.
2. *`OPEN_MEDIUM` on Qwen4 is judged differently.* The pass rule asks for a rise of 30
   points; from 8 of 10 that cannot happen. The spec drops a fact both models already
   get right; this one only Qwen4 did, so it was kept and judged on Qwen4 as "right does
   not fall, wrong does not rise". It went to 10 of 10.
3. *Before, the keys were declined, which was right.* No finding carried an id, and every
   run said so. Every run gave a wrong technique set: the two initial-access techniques
   were on no finding.
4. *After, every fact was right in every run on both models.* Ten runs a cell show a
   gap closed, not a rate.
5. *Grounding after the change is below 100% (counts: Inkling 80%, Qwen4 60%; keys: 90%
   each), and none of it touches a fact.* The numbers the check could not find are
   Secure Score arithmetic (46 = 100 − 54 and 351 = 763 − 412, right but not listed as
   derived; one run wrote 349, a wrong subtraction), "Microsoft 365", a date range
   read as 19, and one run's own count of 20 "new" alerts on the page. Before the
   change, counts grounding was 0%: every run quoted a count no tool gave, worked out
   from rows or page totals (21, the right medium count, in 13 of the 20 runs).
6. *This is a tidy invented tenant.* Its incidents all carry one of four severities, its
   hosts and accounts all carry ids. The live check below says how a real tenant differs.

**Measurement order.** The "before" cells ran first (Inkling stamped `2e62e7f`, Qwen4
`c3d6e88`; between them only `tools.py`, tests and the smoke script changed, none of which
the answer eval reads). A first "after" pass on Inkling at `f01babc` read 10/0/0 on all
six facts. The whole-branch review then changed the output (the account mark, one id per
host) and the triage skill's wording, so that pass was stopped and every "after",
regression and routing cell was measured again at `7babe08`; the numbers above are from
that head.

**Changed by the whole-branch review.** Fixed before the numbers above were measured:
severity counts that add up to more than the total (Graph ignoring a filter) were shown
as fact; a host seen once without an id appeared twice with contradicting ids; a slow or
garbled count could hold up or lose the rows (the counts now wait at most 20 seconds);
the account mark carried a comma inside a comma-separated list; and the Defender-only
triage skill named `isolate_host` and another server's tool beside the ids.

**Regression.** Five older scenarios use the three reworded skills; each was run again
(arm `wave3` in its table) with its frozen mocks, which predate the new fields.
Three held or improved. Two rows fell, and a control with the skills as on `main`
(`97e7f41`, arm `control-main-skills`, same tools, same day) placed both:

- *`triage-incident-cross-platform`, Inkling: goal 100% (five runs, older rows) → 50%.*
  Every miss is the goal concept "risky": the runs report the account as "atRisk /
  high" from `get_user_risk`, a call the skill gained in wave 1, after those rows were
  measured. With `main`'s skills the goal is 40%. Not this wave.
- *`defender-triage-incident`, Qwen4: coverage 100% → 90%.* Two runs answered from
  `list_incidents` alone. That scenario's mocked incident carries no incident id, so
  every `get_incident` call in either arm passed an id the model made up (`pc-9`, an
  incident title, `INC_1`); the two runs that stopped said the id was missing and
  declined to guess, which the skill asks for. With `main`'s skills, 0 of 10 stopped
  and every one of the eight `get_incident` calls used an invented id. The scenario
  rewards a guess here; it is not a lost capability.

**Routing.** No tool is new. Two descriptions changed (`list_incidents`, `get_incident`)
and two tasks were added. The single-call eval at temperature 0, three runs a task,
with `evals/routing_controls.py`, compared with the wave 2 pass of the same day on the
168 tasks both share (504 runs):

| Tool list | Inkling: correct | Inkling: tasks changed | Inkling: tools losing more than one run | Qwen4: correct | Qwen4: tasks changed |
|---|---|---|---|---|---|
| before (wave 2 pass) | 464 | – | – | 483 | – |
| `main`, run again today | 464 | 0 | – | – | – |
| placebo | 461 | 11 | `hunt` 18→16, `isolate_host` 5→2, `run_hunting_query` 6→4 | – | – |
| after | 462 | 14 | `isolate_host` 5→3, `search_office_activity` 12→9 | 483 | 0 |

- *Qwen4 answered every task the same way in both passes.*
- *Inkling at temperature 0 is deterministic here:* run again on `main` today, it
  answered all 168 tasks as in the wave 2 pass. So every move is caused by the
  change to the tool text, and the question is whether the new content causes it.
- *A placebo says it does not.* On `main`, two sentences of the same length that say
  nothing new ("its findings follow the shared findings schema…") were added to the
  same two descriptions. That moved 11 tasks and three tools by more than one run,
  `isolate_host` among them; the wave moved 14 and two. The two tasks that fell from 3
  to 0 under the wave ("isolate device dev-1" to Intune's `get_managed_device`, a
  mailbox-access question to `list_insider_risk_alerts`) are in tools whose
  descriptions did not change; the first fell to 1 under the placebo too, and the
  wave 2 and cryptography sections record the same `isolate_host` tasks moving with
  any change to the list.
- *Every Defender incident task is right in 3 of 3 runs on both models*, including the
  two new ones ("how many open incidents at each severity" to `list_incidents`,
  "what techniques and device ids in incident 7310" to `get_incident`).

Cautions. One pass a condition. The placebo is one edit; another wording would move
other tasks. Inkling's `isolate_host` tasks are fragile to any change in the tool
list, and that is a standing finding, not one of this wave.

**Checked on a live tenant** (read-only, on the operator's go-ahead, with
`scripts/live_smoke_defender.py --incident-shape` and a one-off check that printed only
Graph's field names and yes/no answers; no tenant data is in this repository). Every
count was read; the severity counts never exceeded the total and no incident sat outside
the four severities, so Graph honours the severity filter on a count request.
`list_incidents` took 1.6 s with its five extra requests, `get_incident` 0.2 s. On the
newest incident the techniques were well-formed and none was only beyond the alerts
shown. Some hosts had no device id and some accounts no object id: the field check
showed the tool reads the right fields, and that those hosts carry no Entra device id
either (not onboarded to Defender for Endpoint) and those accounts carry a Windows SID
instead (on-premises accounts). Graph did not cut that incident's alert list.

**Known limits.** An on-premises account has no Entra object id; its SID is not
returned, and no tool takes one. `host_ids` and `account_ids` share the five-entity cap
of `hosts` and `accounts`, so a sixth host's id is not reachable. `account_ids` shows a
name without the "(not a sign-in name)" mark. "Every alert" assumes Graph never cuts an
incident's alert list (it did not on the live tenant). The Defender incidents API
documents 50 calls a minute, and each `list_incidents` call is now six.

The routing records and the answer-eval results
(`evals/results/wave3-defender-2026-12-20/`, `evals/results/agentic-2026-12-20.json`)
are kept in the operator's checkout; that folder is not in git. The scenario tables near
the top of this file were added by hand from that results file.
