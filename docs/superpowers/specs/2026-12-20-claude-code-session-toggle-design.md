# Claude Code: f0_sectools on or off per session — design (short)

Approved by the user 2026-12-20.

## Intent

A quick way to switch the f0_sectools servers, tools and skills on or off for a
single Claude Code session. Claude Code had none of them wired, and a permanent
wiring would attach live credentials and a hosted-model data path to every
development session in the checkout.

## Goals / non-goals / anti-goals

- Goal: one command turns everything on for a session; plain `claude` stays off.
- Goal: per-server control mid-session (`/mcp`).
- Non-goals: Codex (parked), the gated-write server, personas, any change to
  `core/` or a server.
- Anti-goal: f0_sectools loading into a session the operator did not start
  with it; any server running without cloud mode under this hosted model.

## Approaches considered

| | Toggle | Trade-off |
|---|---|---|
| **A. Per-session plugin + launcher (picked)** | `claude-f0` = `claude --plugin-dir … --settings …`; off = `claude` | Off by default, nothing installed; switching needs a restart (`claude-f0 --resume` keeps the conversation) |
| B. Installed plugin, enable/disable | `/plugin` or `claude plugin enable/disable` | Persistent, flips in-session, but once on it is on for every session |
| C. `--mcp-config` + `/mcp` | servers only | Per-server control, but skills fall outside the switch |

The user picked A.

## Design

- `integrations/claude-code/plugin/` — `.claude-plugin/plugin.json`
  (`f0-sectools`), `.mcp.json` with the 9 read servers (`uv run --directory
  ${CLAUDE_PLUGIN_ROOT}/../../.. <script>`, `env.F0_MODEL_BOUNDARY=cloud`),
  `skills/` with one relative symlink per skill. A spike confirmed
  `--plugin-dir` loads in place (`${CLAUDE_PLUGIN_ROOT}` is the folder itself)
  and follows symlinked skill dirs.
- `integrations/claude-code/claude-f0` — resolves its own location and execs
  `claude --plugin-dir "$here/plugin" --settings "$here/f0-settings.json" "$@"`.
- `integrations/claude-code/f0-settings.json` — deny `Read`/`Edit` of `.env*`
  and the common `Bash` forms of running `scripts/`. A speed bump, documented
  as such, not a wall.
- Drift guard in `integrations/test_integrations_valid.py`: server set =
  workspace servers minus pa-actions, every entry in cloud mode, no real paths,
  skill links complete and relative, launcher executable and passing `"$@"`.

## My calls (not asked)

- `f0-pa-actions` left out rather than shipped disabled: cloud mode refuses its
  writes, so it would only add tools.
- Server names keep the `f0-` prefix inside the plugin, matching every other
  runtime and the docs, at the cost of a longer tool name
  (`mcp__plugin_f0-sectools_f0-defender__…`).
- The launcher lives in the repo; the operator links it onto `PATH` once.
