# Troubleshooting

By design, most failure modes surface as a **`posture` finding** (an actionable
message) rather than a crash. Here's how to read them.

## "Permission '<X>' not granted"

The app registration lacks a Microsoft Graph permission (or admin consent
wasn't granted). Add the permission listed in the finding to your app
registration, grant admin consent, and retry.

- Defender incidents → `SecurityIncident.Read.All`
- Defender hunting → `ThreatHunting.Read.All`
- Defender alerts → `SecurityAlert.Read.All`
- Entra risky users → `IdentityRiskyUser.Read.All` (needs **Entra ID P2**)
- Entra risk detections → `IdentityRiskEvent.Read.All` (needs **Entra ID P2**)
- Entra sign-ins, directory changes, MFA registration → `AuditLog.Read.All` (sign-ins also need **Entra ID P1**)

The required permissions are documented in each server's `.env.<platform>.example`.

## "Rate limited by the platform — temporarily unavailable"

Microsoft Graph throttled the request (HTTP 429) and the client's retries were
exhausted. The Identity Protection endpoints (`riskyUsers`, `riskDetections`)
throttle aggressively, especially after repeated calls. **Wait a few minutes and
retry once** — don't hammer it, which refreshes the throttle window.

## The first agent-inventory call is slow or times out

The first call collects one snapshot through Microsoft Graph. On a tenant with
hundreds of agents that can take several seconds. The four agent tools share the
snapshot and answer from a cache for the next five minutes. If your client's
tool timeout cut the first call, call again: it usually answers from the cache.

## A rule says "not evaluated", or the endpoint list says its source was not read

The server could not read the input for that rule or list, and it says so
instead of showing zero. The finding names the missing application permission.
Grant it to the app registration and give admin consent. The Defender half
needs `ThreatHunting.Read.All`. The full permission table is in
`servers/agents-mcp/.env.agents.example`.

That applies when the finding's cause is `denied`. When the cause is an error
code (for example `error:503`) and not `denied`, the read failed for another
reason: retry in a few minutes, when the next snapshot is taken. Granting a
permission changes nothing in that case.

## The model doesn't call any tool

- Confirm the model is **tool-calling capable** (Qwen3 / GPT-OSS / Gemma 4) and
  that tool use is enabled in the runtime.
- Make sure the system prompt / persona is set (non-skill UIs) so the model
  knows the tools and when to use them.
- Small models pick the wrong tool when too many are present — start with one
  server, or use per-server tool scoping.
- Score the model with the [eval harness](getting-started.md#optional-measure-your-models-tool-calling-reliability);
  a low tool-selection rate means that model isn't good enough for the task.

## "Missing required environment variables"

The server couldn't find a credential it needs. The error names the missing
variables *and* where it looked, which tells you which of two problems you have:

- **`found .env.<platform> in <dir>`** — the file exists but is missing a key.
  Add it there. Compare against
  `servers/<platform>-mcp/.env.<platform>.example`.
- **`no .env.<platform> was found`** — there is no credential file. Create one
  at the repo root, or set `F0_SECTOOLS_ENV_DIR` to the directory holding your
  `.env.*` files (useful for keeping credentials outside the checkout).

Servers locate `.env.<platform>` by searching the working directory and its
parents, then the installed package's checkout — so launching your runtime from
a subdirectory of the repo works. Variables already exported in the environment
always win over the file, which is how container and systemd deployments supply
credentials without a file at all.

**Only `<PLATFORM>_*` variables are read from the file.** Anything else in it is
ignored, so one platform's file cannot set another platform's credential or
change the process environment (a stray `HTTPS_PROXY` in a `.env` would
otherwise be honoured on outbound calls carrying a live token). If you need a
proxy or other process-wide setting, export it in the environment that launches
your runtime rather than putting it in a `.env.<platform>` file.

## "Action … not taken: gated writes are refused while tool results go to a hosted model"

The full title names the action, for example "Action
defender.isolate_host not taken: gated writes are refused while tool results go
to a hosted model". The servers run with `F0_MODEL_BOUNDARY` set to a value
other than `local`, and in that mode every gated write is refused on its first
call. Nothing was requested, consumed or sent to the platform. Do the action in
the vendor console, or from a session with a local model and the variable unset;
don't retry it here. Any value but unset, empty or `local` counts, `off`
included; a server's start-up line on stderr shows the value it read. See
[running behind a hosted model](../explanation/security-model.md#running-behind-a-hosted-model-opt-in)
and [gated actions](gated-actions.md).

## "… temporarily unavailable — result withheld, egress log not writable"

The full title starts with the tool's name, for example "list_incidents
temporarily unavailable — result withheld, egress log not writable". The servers
run with `F0_MODEL_BOUNDARY` set to a value other than `local`, and the tool's
result could not be written to the egress log, so it was not returned. The
finding's `error_type` evidence names the exception type. Check free space and
permissions on `$F0_EGRESS_DIR` (default `~/.f0sectools/egress/`; set it to an
absolute path), and that no file sits where the directory, or its `payloads/`
directory when `F0_EGRESS_LOG_PAYLOAD` is on, should be. Then retry the call. See
[the egress log](../explanation/security-model.md#the-egress-log).

## Tool not found / wrong name

Runtimes prefix MCP tool names differently (Hermes
`mcp_f0-defender_list_incidents`, Claude Code `mcp__f0-defender__list_incidents`).
Use the name your client lists; skills refer to the base name and the model
maps it.

## A server won't start

Run it directly to see the error:
```bash
uv run f0-defender-mcp     # stdio server; Ctrl-C to stop
```
If `uv` isn't found by your runtime, use its absolute path (`which uv`).

## Still stuck

Run the smoke script for a clean, redacted end-to-end check:
```bash
uv run python scripts/live_smoke_defender.py
```
