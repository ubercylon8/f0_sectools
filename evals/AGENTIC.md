# Multi-step (agentic) skill scorecard

The July 2026 table (older models, pre-grounding scoring) is kept in [AGENTIC-2026-07.md](AGENTIC-2026-07.md).

Endpoint `` · generated 

One table per scenario, one row per model and arm (an arm is the skill text the run used). Columns: **coverage** and **goal** over all runs; **grounded** (the answer names nothing the tools did not return) and **attribution** (`right/declined/wrong`) over runs that did not error; **median s** and **median completion tokens** per run; **errors** is errored runs / runs. `err` = every run errored; `–` = not run or not available.

## Speed & footprint

Median wall-clock to drive **one scenario** end-to-end (multi-step loop against mock tools), across that model's cells, and resident **VRAM** where the endpoint reports it (Ollama `size_vram`).

| Model | median s / scenario | VRAM |
|---|---|---|

<!-- findings below: hand-annotated, preserved when the table is regenerated -->
