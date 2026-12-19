# Example MCP client configs

Wiring an f0_sectools server into an MCP-capable agent. Each server ships a
console entry point (`f0-<platform>-mcp`, installed by `uv sync --all-packages`)
and runs as a stdio MCP server; it reads its credentials from `.env.<platform>`
in the repo root (never committed — see `.env.<platform>.example`).

**Tool names differ by runtime.** Skills refer to tools by base name
(`list_incidents`); runtimes prefix them — Hermes `mcp_f0-defender_list_incidents`,
Claude Code `mcp__f0-defender__list_incidents`.

- `mcp.json` — canonical multi-server config (all ten servers) for a generic
  MCP client / Claude Desktop. It leaves `F0_MODEL_BOUNDARY` unset, because a
  generic client may run a local model. If the client's model is hosted by a
  provider, set `F0_MODEL_BOUNDARY=cloud` in every server's environment (in
  Claude Code's format that is `"env": {"F0_MODEL_BOUNDARY": "cloud"}`, as in
  `claude-code.mcp.json`; check your client's documentation for its key). Tool
  results are then logged locally before they are returned, and gated writes
  are refused. See
  [running behind a hosted model](../../docs/explanation/security-model.md#running-behind-a-hosted-model-opt-in).
  **Claude Desktop always uses a hosted model, so it needs
  `F0_MODEL_BOUNDARY=cloud` in every server's environment.** Used as it ships,
  this file gives Claude Desktop no egress log, and writes through the
  gated-write `f0-pa-actions` server (see below) are held back only by its
  write flag and human confirmation, not refused by the boundary.
- `claude-code.mcp.json` — a Claude Code `.mcp.json` wiring one server
  (Tenable). It sets `F0_MODEL_BOUNDARY=cloud` in the server's `env`, because
  Claude Code always runs a hosted model.
- `generic-stdio.json` — a runtime-agnostic single stdio server entry to adapt.

Replace the `/ABSOLUTE/PATH/TO/sec-tools` placeholder with your checkout path.

**`f0-pa-actions` is reachable by default here — unlike every other template.**
This file ships `f0-pa-actions` (the gated-write ProjectAchilles actions
server) with no `enabled: false` equivalent: the generic MCP config format has
no such flag, so the server is wired in and reachable as soon as its
`.env.projectachilles` is populated. opencode and Hermes both ship it disabled;
this template cannot. Remove the `f0-pa-actions` entry, or leave its
`.env.projectachilles` unconfigured, unless you actually want a gated-write
server available to this client.

`integrations/test_integrations_valid.py` guards this file the same way it
guards the Hermes/pi/opencode templates — the server list is checked against
the live registry, the placeholder path is checked, and the caveat above is
checked to still be here, because on this template it is the only safeguard.
