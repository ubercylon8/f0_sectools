# Runtime: pi

[pi](https://pi.dev/docs/latest) (earendil-works) is a minimal, extensible
terminal agent harness. It speaks the same **agentskills.io** skill format we use,
carries personas as prompt templates, and runs local or hosted models — so for
fully-local, privacy-preserving operation, point it at your own endpoint (step 2).

**One caveat up front:** pi **intentionally ships no built-in MCP support**. Our
value is the MCP servers, so we bridge them with the production-ready
[`pi-mcp-extension`](https://pi.dev/packages/pi-mcp-extension) (step 3). No bridge
code is shipped from this repo — you install and configure the extension.

Prerequisite: finish [getting started](../getting-started.md).

## 1. Install pi

Install pi per its [quickstart](https://pi.dev/docs/latest/quickstart).

## 2. Point pi at your local model

Add a local OpenAI-compatible provider in `~/.pi/agent/models.json`:

```json
{
  "providers": {
    "f0-local": {
      "baseUrl": "http://localhost:8000/v1",
      "api": "openai-completions",
      "apiKey": "$OPENAI_API_KEY",
      "models": [
        { "id": "your-model-name" }
      ]
    }
  }
}
```

- `baseUrl` — your local endpoint: vLLM (`:8000`), llama.cpp / `llama-server`
  (`:8080` by default — use whatever port your server listens on), or Ollama
  (`http://localhost:11434/v1`).
- `api` — `"openai-completions"` works for all of the above.
- `apiKey` — a literal, `"$ENV_VAR"`, or `"!command"`. Local servers (Ollama,
  llama.cpp, vLLM) accept any token; a dummy like `"sk-local"` or an env var is fine.
- `id` — the model id your endpoint reports at `GET <baseUrl>/models` (e.g.
  `Qwen3.5-9B` for a llama.cpp `--alias`, or the Ollama tag like `qwen3.5:latest`).

Select the model with `/model` (the file reloads without a restart).

## 3. Bridge in the MCP servers

Install the MCP client extension:

```bash
pi install npm:pi-mcp-extension
```

Then declare our servers in `<checkout>/.pi/mcp.json` (project-level, the
default below) or `~/.pi/agent/mcp.json` (global, every pi session). A ready
copy lives at
[`integrations/pi/mcp.json`](../../../integrations/pi/mcp.json) — copy it and
replace the placeholder path with your checkout:

```json
{
  "settings": { "toolPrefix": "mcp", "requestTimeoutMs": 30000, "maxRetries": 5 },
  "mcpServers": {
    "f0-defender": {
      "command": "uv",
      "args": ["run", "--directory", "/ABSOLUTE/PATH/TO/sec-tools", "f0-defender-mcp"],
      "transport": "stdio",
      "lifecycle": "eager"
    }
  }
}
```

(The shipped file wires all ten servers, including `f0-pa-actions` — the
gated-write ProjectAchilles companion, whose write tools stay inert without
`PROJECTACHILLES_ALLOW_WRITE=true` and a per-action confirmation token.)

**Prefer the sync script over hand-copying.** From the repo root:

```bash
uv run python scripts/sync_pi_config.py
```

It renders the template into `<checkout>/.pi/mcp.json` (placeholder path →
your checkout, `uv` → its absolute path) and symlinks the `AGENTS.md` beside it
to the repo copy. It is idempotent — re-run it after every
`git pull` so new servers appear in pi without manual edits, or make it
automatic with a local git hook:

```bash
echo 'uv run python scripts/sync_pi_config.py' >> .git/hooks/post-merge
chmod +x .git/hooks/post-merge
```

**Scope.** The default is project-level, because `pi-mcp-extension` reads
`<cwd>/.pi/mcp.json` and lets it win over the global config: the ten servers
then load only when pi runs in this checkout, instead of putting their tool
schemas in front of the model in every unrelated pi session. Pass
`--pi-home ~/.pi/agent` if you do want them everywhere — that directory must
already exist, while the project one is created on demand. Note the extension
matches `<cwd>` exactly and does not walk up, so start pi from the repo root.

Skills and persona prompts never need syncing: step 5 points pi at the repo's
`skills/` and `integrations/pi/prompts/` directories in place, so they always
track your checkout. CI enforces the template itself can't drift from the
server list (`integrations/test_integrations_valid.py`).

- `lifecycle: "eager"` connects the server **at session start**, so its tools are
  visible to the model immediately. With `"lazy"` (the extension's default) the
  server stays disconnected — and its tools stay hidden — until you run
  `/mcp:start <name>`, so the model can't call them. Use `eager` for servers you
  want the model to drive. Eager does spawn all six at startup (a few seconds);
  set rarely-used servers to `lazy` and `/mcp:start` them on demand if you prefer.
- `command` — if pi can't find `uv` on the spawned process's `PATH`, use its
  absolute path (from `which uv`, e.g. `/home/you/.local/bin/uv`).
- **No credentials here.** Each server loads its own `.env.<platform>` from the
  repo root — secrets never enter `mcp.json`.
- Bridged tools appear as `mcp_f0_<server>_<tool>` — `pi-mcp-extension` sanitizes
  the `-` in the server name to `_`, so e.g. `mcp_f0_defender_list_incidents`
  (underscores, unlike Hermes' `mcp_f0-defender_…`). Skills still work unchanged
  because they reference tools by **base name** (`list_incidents`), which the
  model maps via the descriptions.
- Check server status anytime with `/mcp` (or `/mcp <name>` for its stderr log).

## 4. Base identity (the SOUL.md equivalent)

pi has no `SOUL.md`; it auto-loads context files — one per directory, from
`~/.pi/agent/` and from the working directory upward, taking the first of
`AGENTS.override.md`, `AGENTS.md`, `CLAUDE.md`. It does **not** read
`<checkout>/.pi/`, so nothing in step 3 wires the identity.

Matching the project scope of the servers, this repo ships a tracked
[`AGENTS.md`](../../../AGENTS.md) at its root: an entry point that routes
between developing f0_sectools (→ `CLAUDE.md`) and operating a SOC (→ the
personas below), since `AGENTS.md` is read *instead of* `CLAUDE.md`, not
alongside it. Start pi from the checkout root and you get it for free — nothing
to install.

The operator identity itself is [`integrations/pi/AGENTS.md`](../../../integrations/pi/AGENTS.md),
the read-only / never-fabricate baseline the root router links to and the
personas in step 6 layer on top of. To apply it to *every* pi session
instead — including outside this checkout — install globally, which also links
the identity for you:

```bash
uv run python scripts/sync_pi_config.py --pi-home ~/.pi/agent
```

It carries the same read-only / never-fabricate principles as the Hermes
`SOUL.md`. (For a full system-prompt replacement instead, use `.pi/SYSTEM.md`.)

## 5. Skills

Load our skills unmodified by adding the directory to `~/.pi/agent/settings.json`:

```json
{
  "skills": [
    "/ABSOLUTE/PATH/TO/sec-tools/skills",
    "-/ABSOLUTE/PATH/TO/sec-tools/skills/README.md"
  ]
}
```

They're the same agentskills.io `SKILL.md` packages Hermes uses. pi loads names
and descriptions at startup and reads the full skill on demand; invoke one
explicitly with `/skill:name`, or pass `--no-skills` to disable discovery.

> pi also scans root-level `.md` files in the skills dir as skill candidates, so
> it flags `skills/README.md` at startup (`description is required`). It's harmless
> — the 20 real skills still load — and the `-…/skills/README.md` force-exclude
> above silences it.

## 6. Personas (prompt templates)

pi carries personas as **prompt templates** — one `.md` per lens, invoked as a
slash command. Point pi at ours in `settings.json`:

```json
{ "prompts": ["/ABSOLUTE/PATH/TO/sec-tools/integrations/pi/prompts"] }
```

This registers `/ciso`, `/threat-hunter`, `/detection-engineer`, and
`/security-engineer` — the same four lenses as Hermes, over the base `AGENTS.md`
identity. **Invoke a lens with your request as its argument**, e.g.
`/ciso give me a posture summary`.

Note the difference from Hermes: a pi prompt template is sent as a **turn**, not a
persistent overlay like Hermes' `/personality`. So `/ciso` on its own just adopts
the lens and asks what you need (it won't act until you give it a request), and
you re-invoke the lens on later turns to keep it.

## 7. Use it

```text
/ciso give me a security posture summary
# → defender-posture-summary skill → mcp_f0_defender_get_secure_score +
#   mcp_f0_defender_list_incidents, framed for an executive.

/threat-hunter hunt for PowerShell downloads today
# → defender-threat-hunt skill → mcp_f0_defender_run_hunting_query (KQL, bounded).
```

## Running behind a hosted model

pi can run hosted models. If you select one for a session that uses these
servers, set `F0_MODEL_BOUNDARY=cloud` for every f0 server, so each server
logs every tool result locally before returning it and refuses every gated
write. Read
[running behind a hosted model](../../explanation/security-model.md#running-behind-a-hosted-model-opt-in)
first; the data leaves the host on purpose in this mode.

On Linux and macOS, the form that always works is to set the variable in
each server's own command, with `/usr/bin/env`, in `<checkout>/.pi/mcp.json`:

```json
"f0-defender": {
  "command": "/usr/bin/env",
  "args": ["F0_MODEL_BOUNDARY=cloud", "/home/you/.local/bin/uv", "run", "--directory", "/home/you/sec-tools", "f0-defender-mcp"],
  "transport": "stdio",
  "lifecycle": "eager"
}
```

Do the same for every `f0-` entry. Notes:

- `scripts/sync_pi_config.py` rewrites every entry that points at this
  checkout, so running it (or the `post-merge` hook) removes the change.
  Re-apply it after each sync while you work with a hosted model.
- Whether pi or `pi-mcp-extension` passes pi's own environment on to the
  servers has not been verified for this guide, so do not rely on exporting the
  variable before launching pi. If the extension documents a per-server
  environment key, that is an alternative; this guide does not name one.
- The variable must be in the server's process environment. It has no effect
  inside a `.env.<platform>` file.
- If the model can run shell commands, the log is complete only if it is
  denied the repository's `scripts/`, and the mode does not protect your
  `.env.<platform>` files; see the security model's
  [credentials](../../explanation/security-model.md#credentials) advice.
- The operator identity, `integrations/pi/AGENTS.md`, says "You run on the
  operator's own infrastructure with a local model — privacy is the point."
  That is false with a hosted model. Replace the sentence so the model does
  not repeat the claim. A global install makes `~/.pi/agent/AGENTS.md` a
  symlink to this file, so the edit changes the tracked file; restore it with
  `git checkout -- integrations/pi/AGENTS.md` when you go back to a local
  model. See the security model's [identity text](../../explanation/security-model.md#the-agents-identity-text) note.

## Notes

- Everything is read-only; no gated write actions are exposed.
- The `skills/` are the same files Hermes and Claude Code use — no pi-specific
  copies.
- pi extensions run with full permissions — install `pi-mcp-extension` only from
  the trusted source linked above.
- Wiring for this runtime lives in
  [`integrations/pi/`](../../../integrations/pi/) (`mcp.json`, `AGENTS.md`, and the
  four persona prompt templates).
