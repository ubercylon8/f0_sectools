# Runtime: Claude Code

[Claude Code](https://code.claude.com) is a terminal agent with native MCP and
the same **agentskills.io** skill format f0_sectools uses — so our skills work
unmodified. (Note: Claude Code runs Anthropic's hosted models, not a local
model. Use it for development and for driving the tools where local-only privacy
isn't required; for fully-local operation use Hermes or LM Studio.)

Prerequisite: finish [getting started](../getting-started.md).

## Add the MCP servers

From the repo root:

```bash
claude mcp add f0-defender -e F0_MODEL_BOUNDARY=cloud -- uv run --directory "$(pwd)" f0-defender-mcp
claude mcp add f0-entra    -e F0_MODEL_BOUNDARY=cloud -- uv run --directory "$(pwd)" f0-entra-mcp
```

`F0_MODEL_BOUNDARY=cloud` is set unconditionally here because Claude Code always
sends tool results to a hosted model. With it, each server logs every tool
result locally before returning it and refuses every gated write; see
[running behind a hosted model](../../explanation/security-model.md#running-behind-a-hosted-model-opt-in)
for what that does and does not cover. The variable must be in the server's
process environment (`-e`, or `env` in `.mcp.json`); it has no effect inside a
`.env.<platform>` file.

Or add a project-scoped `.mcp.json` (same `mcpServers` format as
[`examples/mcp/mcp.json`](../../../examples/mcp/mcp.json)), with
`"env": {"F0_MODEL_BOUNDARY": "cloud"}` in every server entry, as in
[`examples/mcp/claude-code.mcp.json`](../../../examples/mcp/claude-code.mcp.json).

Tools appear as `mcp__f0-defender__list_incidents`, etc.

**Shell access.** Claude Code gives the model a shell. The egress log is then
complete only if you deny it the repository's `scripts/` (they call the tools
without going through the log), and the mode does nothing to keep the model
away from your `.env.<platform>` files. Keep those outside the checkout with
`$F0_SECTOOLS_ENV_DIR`, and deny `.env*` and `scripts/` in Claude Code's
permission settings.

## Use the skills

Claude Code discovers skills from `.claude/skills/` (project) or
`~/.claude/skills/`. Make our skills available, e.g. symlink them:

```bash
mkdir -p .claude/skills
ln -s "$(pwd)/skills/defender/triage-incident"  .claude/skills/triage-defender-incident
ln -s "$(pwd)/skills/defender/posture-summary"  .claude/skills/defender-posture-summary
ln -s "$(pwd)/skills/defender/threat-hunt"      .claude/skills/defender-threat-hunt
```

Then ask naturally ("triage our active incidents", "posture summary") and the
matching skill activates.

## Personas

Claude Code has no `/personality` switch. For a role lens, paste the relevant
mode from [`prompts/f0-sectools-system-prompt.md`](../../../prompts/f0-sectools-system-prompt.md)
into your request, or add it to a project `CLAUDE.md`.

## Notes

- Everything is read-only; no gated write actions are exposed yet.
- Skills are the **same files** used by Hermes — no Claude-specific copies.
