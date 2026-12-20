# Runtime: Claude Code

[Claude Code](https://code.claude.com) is a terminal agent with native MCP and
the same **agentskills.io** skill format f0_sectools uses — so our skills work
unmodified. (Note: Claude Code runs Anthropic's hosted models, not a local
model. Use it for development and for driving the tools where local-only privacy
isn't required; for fully-local operation use Hermes or LM Studio.)

Prerequisite: finish [getting started](../getting-started.md).

## Switch f0_sectools on for one session (recommended)

The repo ships the servers and skills as a Claude Code plugin,
[`integrations/claude-code/plugin/`](../../../integrations/claude-code/plugin/),
and a launcher that loads it for **one session only**. Link the launcher onto
your `PATH` once:

```bash
ln -s "$(pwd)/integrations/claude-code/claude-f0" ~/.local/bin/claude-f0
```

Then:

| You want | Run |
|---|---|
| f0_sectools **on** | `claude-f0` (arguments pass through: `claude-f0 --resume`, `claude-f0 -c`) |
| f0_sectools **off** | `claude` — nothing is installed, so a plain session has none of it |
| one server off, mid-session | `/mcp`, then disable it (for example everything but Defender and Entra) |

What `claude-f0` loads:

- **9 read-only MCP servers**, every one in cloud mode (below). The gated-write
  server `f0-pa-actions` is left out: cloud mode refuses its writes anyway.
  Tools appear as `mcp__plugin_f0-sectools_f0-defender__list_incidents`, etc.
- **All 32 skills**, as links into `skills/` (no copies). They are namespaced by
  the plugin: invoke one with `/f0-sectools:triage-defender-incident`, or just
  ask ("triage our active incidents") and the matching skill activates.
- **[`f0-session-prompt.md`](../../../integrations/claude-code/f0-session-prompt.md)**,
  appended to the system prompt. It tells the model that a list stops at 100 rows
  with no page 2, that totals come from the summaries, and that it sees further
  by narrowing the question (time window, severity, host or user) and asking
  again.
- **[`f0-settings.json`](../../../integrations/claude-code/f0-settings.json)**,
  which denies reading or editing `.env*` files and running `scripts/` — see
  *Shell access* below.

Check what loaded without starting a conversation:

```bash
claude-f0 plugin details f0-sectools   # 32 skills, 9 MCP servers
claude-f0 mcp list                     # each plugin:f0-sectools:* server should say Connected
```

`mcp list` only starts each server and lists its tools; no platform is called
until a tool is.

### Cloud mode

Every server in the plugin runs with `F0_MODEL_BOUNDARY=cloud`, set
unconditionally because Claude Code always sends tool results to a hosted
model. With it, each server logs every tool result locally (under
`~/.f0sectools/egress/`) before returning it, withholds any result it cannot
log, and refuses every gated write; see
[running behind a hosted model](../../explanation/security-model.md#running-behind-a-hosted-model-opt-in)
for what that does and does not cover. It is a declaration, not a privacy
feature: the data leaves the host on purpose.

## Wire it in permanently (alternative)

If you want the servers in every session instead, add them yourself from the
repo root:

```bash
claude mcp add f0-defender -e F0_MODEL_BOUNDARY=cloud -- uv run --directory "$(pwd)" f0-defender-mcp
claude mcp add f0-entra    -e F0_MODEL_BOUNDARY=cloud -- uv run --directory "$(pwd)" f0-entra-mcp
```

The variable must be in the server's process environment (`-e`, or `env` in
`.mcp.json`); it has no effect inside a `.env.<platform>` file. Or add a
project-scoped `.mcp.json` (same `mcpServers` format as
[`examples/mcp/mcp.json`](../../../examples/mcp/mcp.json)), with
`"env": {"F0_MODEL_BOUNDARY": "cloud"}` in every server entry, as in
[`examples/mcp/claude-code.mcp.json`](../../../examples/mcp/claude-code.mcp.json).
Tools then appear as `mcp__f0-defender__list_incidents`, etc.

For skills, Claude Code discovers `.claude/skills/` (project) or
`~/.claude/skills/`; link the ones you want, e.g.:

```bash
mkdir -p .claude/skills
ln -s "$(pwd)/skills/defender/triage-incident"  .claude/skills/triage-defender-incident
```

## Shell access

Claude Code gives the model a shell. The egress log is then complete only if
the model cannot run the repository's `scripts/` (they call the tools without
going through the log), and cloud mode does nothing to keep the model away from
your `.env.<platform>` files. `claude-f0` covers both twice: the session prompt
tells the model not to, and `f0-settings.json` denies reading or editing any
`.env*` file anywhere on disk (`Read(//**/.env*)`; a pattern without `//` only
covers the working directory) and any command that runs `scripts/`
(`Bash(*scripts/*)`, which matches `scripts/` anywhere in the command, so a
full path or a quoted one is covered too, at the cost of also refusing harmless
commands such as `ls scripts/`). Those rules were
probed in headless sessions and block every form tried, but they match
patterns: a determined model can still get around them (`cd scripts && …`). Keep the `.env` files outside the checkout with
`$F0_SECTOOLS_ENV_DIR` as well.

## Personas

Claude Code has no `/personality` switch. For a role lens, paste the relevant
mode from [`prompts/f0-sectools-system-prompt.md`](../../../prompts/f0-sectools-system-prompt.md)
into your request, or add it to a project `CLAUDE.md`.

## Notes

- Only read tools are available: the plugin leaves out the gated-write server,
  and cloud mode refuses Defender's `isolate_host` / `release_host`.
- Skills are the **same files** used by Hermes and opencode — no Claude-specific copies.
