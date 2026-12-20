# Claude Code integration

Wiring only (Critical Rule 9) — no skill content lives here.

| File | What it is |
|---|---|
| `claude-f0` | Launcher: `claude --plugin-dir plugin --settings f0-settings.json --append-system-prompt-file f0-session-prompt.md "$@"`. f0_sectools is on for that session only; plain `claude` stays off. |
| `plugin/.claude-plugin/plugin.json` | Plugin manifest (`f0-sectools`). |
| `plugin/.mcp.json` | The 9 read-only servers, each with `F0_MODEL_BOUNDARY=cloud`. `f0-pa-actions` is left out. Paths are relative to `${CLAUDE_PLUGIN_ROOT}`, which `--plugin-dir` expands to this folder in place. |
| `plugin/skills/` | One relative symlink per skill in `skills/`, named after its frontmatter `name`. |
| `f0-session-prompt.md` | Appended to the system prompt: lists stop at 100 rows with no page 2, totals come from summaries, narrow and query again to see more; cloud-mode reminders. |
| `f0-settings.json` | Deny rules: `Read`/`Edit(//**/.env*)` (absolute, so a `.env` outside the checkout is covered too) and `Bash(* scripts/*)`, `Bash(*/scripts/*)` plus the no-space forms, so the egress log is not bypassed by the obvious routes. |

Operator guide: [docs/user-guide/runtimes/claude-code.md](../../docs/user-guide/runtimes/claude-code.md).

Drift guard: `integrations/test_integrations_valid.py` fails CI when a server or
skill is added or removed without updating `plugin/.mcp.json` or
`plugin/skills/`, or when a server loses cloud mode. Adding a skill:

```bash
ln -s ../../../../skills/<category>/<dir> integrations/claude-code/plugin/skills/<name>
```
