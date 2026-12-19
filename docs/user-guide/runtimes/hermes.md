# Runtime: Hermes Agent

[Hermes Agent](https://hermes-agent.nousresearch.com/docs/) (Nous Research) is the
recommended runtime for f0_sectools: skills-aware, native MCP, an
OpenAI-compatible model backend you point at your local endpoint, and a
first-class persona system.

Prerequisite: finish [getting started](../getting-started.md) (install +
credentials + verify).

## What Hermes gives us

- **Native MCP** — our stdio servers plug in directly via `mcp_servers`, no bridge.
- **agentskills.io skills** — our `skills/` load in place with progressive
  disclosure.
- **Two-layer personas** — a durable base identity (`SOUL.md`) plus switchable
  session lenses (`agent.personalities` + `/personality`). Our four role personas
  are the lenses — see [Personas](#personas-the-two-layer-model).
- **Profiles** — isolated Hermes installations for multi-tenant or dedicated-bot
  deployments. A *different* thing from personas — see
  [Profiles](#profiles-deployment-pattern).

## Setup

Hermes profiles let you install f0_sectools in one command. The recommended path:

### Install the distribution (recommended)

1. **Clone and sync** the f0_sectools repo:
   ```bash
   git clone https://github.com/ubercylon8/f0_sectools.git
   cd f0_sectools
   uv sync --all-packages
   ```

2. **Create credential files** at the repo root, one per platform:
   ```bash
   # Copy the templates from each server directory and fill in your API credentials
   cp servers/defender-mcp/.env.defender.example .env.defender
   cp servers/entra-mcp/.env.entra.example .env.entra
   cp servers/limacharlie-mcp/.env.limacharlie.example .env.limacharlie
   cp servers/projectachilles-mcp/.env.projectachilles.example .env.projectachilles
   cp servers/intune-mcp/.env.intune.example .env.intune
   cp servers/tenable-mcp/.env.tenable.example .env.tenable
   cp servers/purview-mcp/.env.purview.example .env.purview
   cp servers/sentinel-mcp/.env.sentinel.example .env.sentinel
   cp servers/agents-mcp/.env.agents.example .env.agents
   ```
   No credentials are stored in Hermes — the MCP servers load them from these files at the repo root.

3. **Install the f0sectools profile** into Hermes:
   ```bash
   hermes profile install ./integrations/hermes/distribution
   ```
   This creates `~/.hermes/profiles/f0sectools/` with:
   - `SOUL.md` (base identity: read-only / never-fabricate principles)
   - `config.yaml` (the ten MCP servers — defender, entra, limacharlie,
     projectachilles, pa-actions, intune, tenable, purview, sentinel, agents — under
     `mcp_servers`, plus personas and skills). Hermes reads MCP servers from
     `config.yaml`, not a separate `mcp.json`.

4. **Set the checkout path** in the profile's environment:
   ```bash
   echo "F0_SECTOOLS_DIR=$(pwd)" >> ~/.hermes/profiles/f0sectools/.env
   ```
   The MCP servers use this to load your `.env.<platform>` files and run tools via
   `uv run --directory`.

5. **Point Hermes at your model**:
   ```bash
   hermes -p f0sectools model
   ```
   Enter the URL of your local OpenAI-compatible endpoint (vLLM, llama.cpp, etc.).

6. **Launch the chat**:
   ```bash
   f0sectools chat
   ```
   (Hermes alias for `hermes -p f0sectools chat`.)

**Security notes:**
- Read-only tools are the default and are always available.
- The `f0-pa-actions` MCP server (gated-write tools for ProjectAchilles — run/schedule tests, cancel tasks) ships **`enabled: false`** in the distribution. Write capability is an explicit opt-in: enable the server *and* set `PROJECTACHILLES_ALLOW_WRITE=true` in `.env.projectachilles`.
- **The confirmation gate is not forge-resistant under Hermes v0.18.2.** The gated-write flow normally depends on an out-of-band human confirmation (`scripts/confirm_action.py` — watcher approval or a single-use token). But Hermes keeps `terminal` as a core tool the model can drive, and `confirm_action.py` has no operator authentication of its own — so a shell-capable model could run it to self-authorize a write and bypass the human step. Per CLAUDE.md's gating rule, *in a runtime where the model has shell access, treat the approval CLI as operator-only and keep write flags off.* **Keep `PROJECTACHILLES_ALLOW_WRITE=false`** unless you accept that risk; the opt-in chat-confirm mode is model-forgeable by design and only suits a supervised session you watch every turn.

### Manual config merge (alternative)

If you prefer to configure Hermes manually:

1. **Install Hermes** and point its model backend at your local OpenAI-compatible
   endpoint (vLLM / llama.cpp) per the Hermes config docs.

2. **Copy the base identity**:
   ```bash
   cp integrations/hermes/distribution/SOUL.md ~/.hermes/SOUL.md
   ```

3. **Merge the config** — combine [`integrations/hermes/config.example.yaml`](../../../integrations/hermes/config.example.yaml)
   into your `~/.hermes/config.yaml`, adjusting paths as needed. It wires:
   - `mcp_servers` → the ten f0_sectools servers (defender, entra, limacharlie,
     projectachilles, pa-actions, intune, tenable, purview, sentinel, agents), launched
     via `uv run --directory`.
   - `skills.external_dirs` → this repo's `skills/` (loaded **in place**, version-controlled).
   - `agent.personalities` → `ciso`, `threat-hunter`, `detection-engineer`,
     `security-engineer`.

   > **Security:** as in the distribution, `f0-pa-actions` (gated writes) ships
   > `enabled: false` in `config.example.yaml` — leave it disabled and keep
   > `PROJECTACHILLES_ALLOW_WRITE=false` unless you accept that a shell-capable
   > model can bypass the confirmation gate under Hermes v0.18.2 (see the Security
   > notes above).

## Skills

Hermes loads skills with **progressive disclosure**: names and descriptions
first, the full `SKILL.md` on demand. They activate three ways — automatically by
description, when you name one, or via `/skill-name`:

```text
skills_list                          # list available skills
give me a security posture summary   # → defender-posture-summary (by description)
/defender-threat-hunt                # invoke explicitly
```

## Personas: the two-layer model

Hermes separates a **durable identity** from **session lenses** — and our four
personas are the lenses:

- **`SOUL.md`** is the base identity (system-prompt slot #1): the read-only /
  never-fabricate principles that follow you everywhere.
- **`agent.personalities`** defines named role lenses, switched at runtime with
  `/personality <name>`. Each overlays `SOUL.md` without replacing it.

```text
/personality ciso                    # executive risk framing
give me a posture summary            # → defender-posture-summary, exec-framed

/personality threat-hunter
hunt for PowerShell downloads today  # → defender-threat-hunt (KQL)
```

The four lenses (`ciso`, `threat-hunter`, `detection-engineer`,
`security-engineer`) are defined in
[`config.example.yaml`](../../../integrations/hermes/config.example.yaml) and
summarized in [using skills & personas](../using-skills-and-personas.md).

> **Personas are `agent.personalities`, not Profiles.** Profiles are a separate,
> heavier concept — see below.

## Optimal use for small local models

f0_sectools targets small local models, where **fewer, well-scoped tools = better
tool selection**. Hermes gives you the knobs:

- **Per-server tool scoping** — expose only the tools a session needs with
  `tools.include` / `tools.exclude` under an `mcp_servers` entry. Trim a broad
  server to the two or three tools a task actually calls.
- **`agent.reasoning_effort`** — raise it for multi-step correlation, lower it for
  simple lookups.
- **`agent.disabled_toolsets`** — drop built-in *non-core* toolsets you don't want
  competing for the model's attention. Note: core tools (`terminal`, `read_file`)
  can't be removed this way in Hermes v0.18.2, so a full "security-only" lockdown
  isn't achievable from config alone yet.

Keeping the live tool count small is the single highest-leverage thing you can do
for reliability on a local model.

## Keeping it current after a repo update

**An installed profile is a copy, not a link.** `hermes profile install` writes
`~/.hermes/profiles/f0sectools/config.yaml` once; pulling a new server into this
repo does not change it. A profile installed before a server shipped simply will
not list that server, and Hermes reports no error — the tools are just absent.

After pulling a version that adds or renames a server, re-install over the
existing profile:

```bash
cd /path/to/sec-tools
hermes profile install ./integrations/hermes/distribution
```

Hermes backs up the previous `config.yaml` alongside it. If you have hand-edited
that file (model routing, gateways, personalities), diff the backup afterwards
and re-apply your changes — the distribution ships our wiring, not your local
tuning.

To check without installing, compare the two lists:

```bash
diff <(grep -oE 'f0-[a-z-]+:' integrations/hermes/distribution/config.yaml | sort -u) \
     <(grep -oE 'f0-[a-z-]+:' ~/.hermes/profiles/f0sectools/config.yaml | sort -u)
```

The equivalent for pi is `scripts/sync_pi_config.py` (see the pi guide), which
merges rather than overwrites and can be wired as a `post-merge` hook.

## Profiles: deployment pattern

A Hermes **profile** is a fully isolated installation — its own `HERMES_HOME`
with separate `config.yaml`, `.env`, `SOUL.md`, memory, sessions, and gateway.
This is **not** a role lens (that's `/personality`); it's a deployment boundary.
Two ways it helps security operations:

- **Multi-tenant / per-engagement isolation.** Run one profile per customer
  tenant. Each carries its own platform credentials, memory, and session history —
  no cross-tenant bleed, reinforcing our per-platform credential isolation.
  ```bash
  hermes profile create acme
  hermes -p acme chat            # drives ACME's tenant only
  hermes profile use acme        # make it the sticky default
  ```
- **Persona-as-a-bot.** Package a single persona into a standalone, always-on bot
  — its own `SOUL.md` (e.g. the CISO lens as the base identity), scoped
  credentials, and a Slack/Discord gateway — for a dedicated "CISO advisor"
  service.

Manage profiles with `hermes profile list|show|rename|delete|export|import`.

> **Security note:** profiles isolate *state*, not the *filesystem* — they are not
> a sandbox. Our read-only tool design remains the safety boundary.

## Running behind a hosted model

Only if you point the profile at a hosted model instead of your local endpoint:
set `F0_MODEL_BOUNDARY=cloud` for every f0 server, so each server logs every
tool result locally before returning it and refuses every gated write. Read
[running behind a hosted model](../../explanation/security-model.md#running-behind-a-hosted-model-opt-in)
first; the data leaves the host on purpose in this mode.

On Linux and macOS, the form that always works is to set the variable in
each server's own command, with `/usr/bin/env`, in the installed profile's `config.yaml`:

```yaml
mcp_servers:
  f0-defender:
    command: /usr/bin/env
    args: [F0_MODEL_BOUNDARY=cloud, uv, run, --directory, "${F0_SECTOOLS_DIR}", f0-defender-mcp]
    enabled: true
```

Do the same for every `f0-` entry. Notes:

- Whether Hermes passes its own environment, or the variables in the profile's
  `.env`, on to the MCP servers it starts has not been verified for this guide.
  Do not rely on it. If Hermes documents a per-server environment setting, that
  is an alternative; this guide does not name one.
- The variable must be in the server's process environment. It has no effect
  inside a `.env.<platform>` file.
- `hermes profile install` overwrites `config.yaml` (keeping a backup), so
  re-apply the change after every re-install, and remove it when you go back to
  a local model.
- Hermes gives the model a `terminal` tool. With a shell, the log is complete
  only if the model is denied the repository's `scripts/`, and the mode does
  not protect your `.env.<platform>` files; see the security model's
  [credentials](../../explanation/security-model.md#credentials) advice.
- The base identity, `SOUL.md`, says "You run on the operator's own
  infrastructure with a local model — privacy is the point." That is false
  with a hosted model. Replace the sentence in the `SOUL.md` Hermes loads
  (`~/.hermes/profiles/f0sectools/SOUL.md` after a profile install,
  `~/.hermes/SOUL.md` after a manual merge) so the model does not repeat the
  claim, and put it back when you go back to a local model. See the security
  model's [identity text](../../explanation/security-model.md#the-agents-identity-text) note.

## Notes

- Hermes prefixes MCP tools as `mcp_<server>_<tool>` (e.g.
  `mcp_f0-defender_list_incidents`). Skills reference tools by base name; the model
  maps them via the tool descriptions.
- Everything is read-only; no gated write actions are exposed.
- The same `skills/` also work in pi, Claude Code, and other agentskills.io
  clients — this integration only adds Hermes-specific config, the base `SOUL.md`,
  and the four personas.
