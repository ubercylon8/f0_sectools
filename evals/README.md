# evals/

The **small-model tool-calling evaluation harness**. It points a real local
model (GPT-OSS, Gemma 4, Qwen3 — served via vLLM or llama.cpp's
OpenAI-compatible endpoint) at a server's tools and measures **callability**:

- **Tool-selection accuracy** — given a natural-language task, is the right tool chosen?
- **Argument-filling success rate** — are arguments populated correctly across N runs?
- **Degradation signals** — tools that score poorly (too many tools, oversized
  enums, nested args) are flagged as **design defects to fix**, reported as
  success rates rather than pass/fail.

Task sets live here as YAML. Run outputs are written to `results/` (gitignored).
A tool that passes contract tests but fails here has a design problem — simplify
the schema, do not lower the bar.

## Scorecard & multi-server eval

To score a single server against a single model, use `evals/run.py` directly
(pass `--server all` to run the combined 28-tool registry — every server's
tools registered at once — which is the ad-hoc composition test: does a model
still pick the right tool when many platforms' tools are all on the table
together):

```bash
uv run python -m evals.run --server all \
  --base-url http://localhost:8000/v1 --model <model-id> --runs 3
```

To sweep **every model in `models.yaml` against every server** (plus `all`) and
produce a model x server matrix, use `evals/scorecard.py`:

```bash
uv run python -m evals.scorecard --base-url http://localhost:11434/v1 --runs 1
# narrow the sweep:
uv run python -m evals.scorecard --base-url ... --models gpt-oss:20b-c128k --servers defender,all
# re-run cells already recorded instead of skipping them:
uv run python -m evals.scorecard --base-url ... --force
# compute and print without persisting anything:
uv run python -m evals.scorecard --base-url ... --no-write
```

Each (model, server) cell is written incrementally to `evals/results/<date>.json`
(gitignored, resumable — an interrupted sweep picks up where it left off and
already-recorded cells are skipped unless `--force`), and the run regenerates
[`SCORECARD.md`](SCORECARD.md), the checked-in markdown table of the latest
sweep.

### Ollama: cap loaded models for a multi-model sweep

Ollama keeps each model resident for ~5 minutes after use (`keep_alive`), so a
sequential sweep can hold several large models in memory at once and OOM on the
third or fourth load — cells then fail with *"server disconnected"* / *"all
connection attempts failed"* (the sweep records these as error cells and
continues; it is not a harness fault). Cap Ollama to one resident model so it
unloads before loading the next:

```bash
# systemd (persists):
sudo systemctl edit ollama   # add:  [Service]\nEnvironment="OLLAMA_MAX_LOADED_MODELS=1"
sudo systemctl restart ollama
# or when launching manually:
OLLAMA_MAX_LOADED_MODELS=1 ollama serve
```

Then resume the sweep — the recorded `ok` cells are skipped and only the failed
ones re-run (delete the error cells from the results JSON first, since any
present cell is skipped without `--force`).

### Routing controls (does one more tool move the other tasks?)

`evals/routing_controls.py` redoes the task-by-task routing counts and the "neutral extra tool" controls the lean-skills pilot reports: one pass of the combined suite per condition, one record per task. `--without TOOL` removes a tool; `--placebo NAME --at TOOL` puts a neutral tool (`get_license_usage`, `get_backup_job`, `get_print_queue` or `get_network_share`) in its position; both drop the tasks that expect TOOL. Both may be repeated to control for several tools at once: each `--placebo` pairs with the `--at` at the same position (unequal counts, or the same placebo or position twice, are an error), and each neutral tool takes the position its tool held in the unchanged registry. The record notes the removed or inserted tools as lists.

    uv run python -m evals.routing_controls run --model M --out base.json [--without TOOL ... | --placebo NAME --at TOOL ...]
    uv run python -m evals.routing_controls compare base.json other.json [more.json ...]

For the four tools of the agents server (`get_agent_summary`, `list_endpoint_agents`, `list_cloud_agents`, `get_agent`), the three conditions are the registry without them, the plain registry with them, and four neutral tools in their places (compare the other two against the first, which holds the tasks none of the four serve):

    uv run python -m evals.routing_controls run --model M --out without.json \
        --without get_agent_summary --without list_endpoint_agents \
        --without list_cloud_agents --without get_agent
    uv run python -m evals.routing_controls run --model M --out with.json
    uv run python -m evals.routing_controls run --model M --out placebo.json \
        --placebo get_license_usage --at get_agent_summary \
        --placebo get_backup_job --at list_endpoint_agents \
        --placebo get_print_queue --at list_cloud_agents \
        --placebo get_network_share --at get_agent
    uv run python -m evals.routing_controls compare without.json with.json placebo.json

`compare` shows, for each later file on the tasks the first holds, the correct runs, the tasks that changed and the tools that lose more than one run. It needs a served model for `run` only.

## Multi-step (agentic) skill eval

`evals/agentic.py` + `evals/agentic_scorecard.py` measure whether a model can drive a
whole `SKILL.md` **procedure**, not just pick one tool. Each scenario in
`evals/scenarios/*.yaml` injects the skill's live `## Procedure`, runs a multi-step
tool-calling loop against deterministic mock tool results, and scores a dual metric —
**tool-coverage%** (order-tolerant) and **goal-reached%** (keyword check on the final
answer, where keywords are grounded in tool output, not the task). It is local-only
(needs Ollama); the harness logic is covered offline by `evals/tests/test_agentic.py`.

Run the matrix (evict between models on a memory-constrained box, as with the scorecard):

    for tag in $(python -c "import yaml;[print(m['tag']) for m in yaml.safe_load(open('evals/models.yaml'))]"); do
      uv run python -m evals.agentic_scorecard --models "$tag" --date 2026-07-12
      curl -s http://localhost:11434/api/chat -d "{\"model\":\"$tag\",\"messages\":[],\"keep_alive\":0}" >/dev/null
    done

Results render to `evals/AGENTIC.md`: one table per scenario, one row per model and
**arm** (an arm is a label for which skill text the run used), with six values per row:
coverage, goal, grounded (the answer has no host-like name, id, date, time or number that is absent from its inputs),
attribution (`right/declined/wrong`, `–` when the scenario has none), median seconds,
median completion tokens, and errors as `errored/runs` (for example `1/10`). `err` in the
six measure columns means every run errored; `–` means not run or not
available. The July 2026 table (older models, older scoring) is kept in
[`AGENTIC-2026-07.md`](AGENTIC-2026-07.md). Ministral 3 was removed from `models.yaml` —
it emits no OpenAI `tool_calls`, so it scores 0 on both evals.

Flags added for arms and reasoning models:

| Flag | Default | Meaning |
|---|---|---|
| `--models-file` | `evals/models.yaml` | which matrix to load (`evals/models-reasoning.yaml` for the llama-swap reasoning models; a row's `reasoning_effort` is passed to the client) |
| `--scenarios` | `*` | glob on the scenario stem |
| `--arm` | `current` | label stored with the cell; a cell is keyed `tag::scenario::arm` |
| `--skills-ref` | none | git ref to read skill text from (resolved once to a sha and stored); none means the working tree, stored as `worktree` |
| `--timeout` | `180` | seconds per model call |
| `--max-tokens` | none | answer limit per call |
| `--temperature` | `server` | `server` leaves `temperature` out of the request so the serving side's per-model sampler settings apply; a number >= 0 sends that value. Anything else exits before any model call |
| `--rescore` | off | recompute scores from the stored run details with no model call, for the file picked by `--date` |

Run one model per command (`--models <tag>`); each cell is saved to
`evals/results/agentic-<date>.json` as it completes (write-then-rename), and a later
command adds to the file and keeps the earlier models' columns. Existing cells are
skipped unless `--force` (a warning on stderr names the cell when its stored skill ref
differs from this command's). An unknown `--models` tag or a `--scenarios` glob that
matches nothing exits with an error listing the valid choices, before any model call. Each cell stores the skill ref and the tools commit
(`+dirty` when the tree had changes, ignoring the generated `AGENTIC.md`), the skill text
the model was sent (`skill_body`, which `--rescore` grounds against), plus every run's answer, trajectory and tool
results, which is what `--rescore` works from.

### Typed fact lines (`facts:`)

Beside or without `attribution:`, a scenario may declare `facts:`: more lines the model
must finish its answer with, each of a type the scorer can grade. `task_as_sent` puts the
attribution lines first and the fact lines after them in one "Finish your answer with
these lines" block; a scenario with only `attribution:` is sent exactly as before.

```yaml
facts:
  RISKY:         {type: choice, choices: ["yes", "no"], expect: "yes",
                  ask: "is the incident's user currently at risk in Entra: yes, no"}
  GLOBAL_ADMINS: {type: number, expect: 31,
                  ask: "how many principals hold Global Administrator"}
  OWNERS:        {type: set, expect: ["a@example.test", "b@example.test"],
                  ask: "sign-in names of ..., comma-separated"}
```

Each key is graded `right` / `declined` / `wrong` on the last `KEY:` line. No line, or
`unknown` / `n/a` / `not determined`, is `declined`. A `number` is right when the first
number on the line equals `expect` as a number (thousands separators removed, `31.0` equals
31, the sign counts, and `31k` or `31%` is wrong), so "at least 25" is wrong when 31 is
expected. A `choice` is right when the first word, lower-cased, equals
`expect`. A `set` is compared as `attribution` sets are (order and case ignored). Quote
`"yes"` and `"no"` in YAML: unquoted they are booleans, and the scenario fails to load
naming the key (as does an unknown type, a non-int number, or a key that is also an
`attribution` key). Each run gains `facts` (the overall) and `fact_lines`; `AGENTIC.md`
adds one `KEY (r/d/w)` column per fact beside Attribution, holding run counts.

What `grounded` cannot see (the check lists what it can read, not everything wrong):

- names with no digit and no dot are not checked (a bare host or account name, a tool or malware name);
- a number passes when it equals any number anywhere in the inputs, whatever it counted there;
- a magnitude suffix is not read (`25k` passes when 25 is supported);
- a supported name followed by `-word` passes;
- a name glued to a leading hyphen is not read as a name.

Repeated runs are meant to be samples: every score here is a rate over `--runs`, so the
default no longer pins temperature to 0 (three of four models gave a byte-identical answer
each run when pinned). The temperature is stored per cell and shown in the `AGENTIC.md`
header; a cell stored without it ran at 0. A cell that already exists with a different
temperature is skipped with a warning unless `--force`. The routing eval (`evals/run.py`,
`evals/scorecard.py`) is unchanged and stays at temperature 0.

## Watching a sweep (dashboard)

A full matrix at `runs=3` takes 12-18 hours, and `SCORECARD.md` is only written
at the end. To watch it live:

```bash
uv run python scripts/eval_dashboard.py     # http://127.0.0.1:8765
```

Read-only and safe to start, stop, or restart mid-sweep — it only reads
`evals/results/*.json`, which `run_matrix` rewrites after every cell.

It shows progress with a column-weighted ETA (the `all` column is several times
slower per cell, so a single pooled mean under-estimates badly), the matrix as a
heatmap that fills in live, and each model's trend across past runs. Any
`error`/`unusable` cell is raised as an alert — `unusable` means the model made
no tool call at all on a whole task set, which is a serving problem (context too
small for the schema), not a capability result.

Two distinctions the views keep deliberately visible, because collapsing them
would misreport coverage as a result: a `pending` cell is never drawn as a low
score, and in the trend a model *dropped from the roster* reads differently from
one *not yet reached* by a running sweep.

> **Never** serve this repo with `python -m http.server` - it would expose
> `.env.defender` and every other credential file over HTTP. The dashboard maps
> no URL to a filesystem path and binds `127.0.0.1` only.
