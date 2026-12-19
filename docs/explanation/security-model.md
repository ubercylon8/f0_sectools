# Security model

*Explanation — what an AI agent wired to your security platforms through
f0_sectools can and cannot do, what stops it, and what is on the record
afterwards. Written for the person who has to approve a deployment.*

## Summary

- **Read-only by default.** Every platform query is read-only. Of the 67
  registered tools, only six can change anything (Defender
  `isolate_host`/`release_host`; ProjectAchilles `run_test`, `schedule_test`,
  `set_schedule_status`, `cancel_tasks`) — and each is disabled until an
  operator sets a per-platform write flag, and then still requires a
  **per-action human confirmation** the model cannot forge.
- **Secrets never reach the model.** Credentials live in per-platform `.env`
  files, are loaded inside the server process, and appear in no return path.
  All output — including errors — is redacted before the agent sees it.
- **Nothing leaves the host by default.** No telemetry, no analytics, no cloud
  API. The only outbound calls are to the security platforms you configured.
  The one exception is opt-in: if you run the tools behind a hosted model, the
  runtime sends tool results to that model's provider — see
  [running behind a hosted model](#running-behind-a-hosted-model-opt-in).
- **Every write is audited** locally: action, target, actor, method, and a
  hash-reference of the confirmation that authorized it.

## Threat model

The design assumes four things can go wrong:

| # | Threat | Primary defense |
|---|---|---|
| T1 | **A misaligned, jailbroken, or simply confused local model** tries to take a destructive action (isolate a host, cancel a fleet's tasks) or is manipulated into trying | Gated writes: flag + out-of-band human confirmation ([below](#gated-write-actions)) |
| T2 | **Prompt injection via platform data.** Alert titles, file names, and log fields are attacker-influenced text that flows into model context | Read-only default limits blast radius to *bad analysis*; any resulting write attempt still hits the T1 gate; bounded output limits exposure |
| T3 | **Credential leakage** into model context, logs, chat transcripts, or upstream model APIs | Credential isolation + centralized redaction ([below](#secrets-and-redaction)) |
| T4 | **Data exfiltration / oversharing** of sensitive security data | Local-only operation (local model, local runtime); bounded, summarized, redacted output. Opt-in exception: with `F0_MODEL_BOUNDARY=cloud` you send tool results to a hosted model on purpose, and each result is logged locally first ([below](#running-behind-a-hosted-model-opt-in)) |

Out of scope — things f0_sectools cannot protect you from: a compromised host
it runs on (an attacker with local root has your `.env` files regardless), a
malicious operator (the human who holds the approval keys), and the security
platforms themselves.

## Gated write actions

The single hard stop for every state-changing tool is `core/gating/` —
implemented once, used by every server, and covered by contract tests that
verify refusal without a flag and without a valid confirmation.

```mermaid
stateDiagram-v2
    [*] --> Disabled: default
    Disabled --> Available: operator sets<br/>PLATFORM_ALLOW_WRITE=true
    Available --> IntentReturned: model calls write tool
    note right of IntentReturned
        finding_type "action" —
        describes target + effect,
        executes NOTHING
    end note
    IntentReturned --> PendingApproval: intent registered<br/>in $F0_GATING_DIR
    PendingApproval --> Approved: watcher keypress (default)<br/>or single-use token (headless)
    PendingApproval --> Expired: TTL elapsed (15 min)
    Approved --> Executed: model repeats the IDENTICAL call —<br/>gate consumes the stored approval
    Executed --> Audited: actor · target · method<br/>→ local audit trail
    Audited --> [*]
```

The rule, in one sentence: **execution requires BOTH an operator-set config
flag AND a fresh per-action human confirmation, delivered on a channel the
model cannot read.**

### Layer 1 — the write flag

Each platform's write tools are absent-in-effect until the operator sets, e.g.,
`DEFENDER_ALLOW_WRITE=true` in `.env.defender`. Without it, a write call
returns a refusal finding. This is a deliberate two-key design: enabling
writes is a *deployment* decision (the flag), while executing one is an
*operational* decision (the confirmation) — neither alone suffices.

### Layer 2 — human confirmation (three surfaces)

**Watcher (default).** The model's first call returns an *intent* finding and
registers a pending request under `$F0_GATING_DIR` (default
`~/.f0sectools/gating/`). The operator runs
`python scripts/confirm_action.py --watch` in their own terminal and approves
with a keypress. The agent then repeats the *identical* call; the gate consumes
the stored approval. **No token ever enters model context** — there is nothing
for the model to fabricate, replay, or leak.

**Token (headless/scripted).** `confirm_action.py <action> "<target>"` prints a
single-use token the operator passes as `confirmation_token`. Properties, as
implemented in `core/gating/actions.py`:

- Only the **SHA-256 hash** of the token is persisted, bound to
  `(action, target, expires_at)`. Plaintext exists only in the operator's
  terminal and the single in-flight tool call.
- **Single-use by construction:** the store unlinks the record *before*
  validating it, so of two concurrent callers exactly one can win.
- **Target-bound:** a token issued for `isolate_host` on `web-01` authorizes
  nothing else.
- **TTL 15 minutes**, expired records swept on every access.

Both surfaces are **forge-resistant** and are the only modes permitted for
destructive or irreversible actions.

**Chat-confirm (opt-in, off by default, never for destructive actions).**
Enabled per platform via `<PLATFORM>_CONFIRM_MODE=chat` (today only the
ProjectAchilles actions server). The operator replies "approved" in chat and
the agent re-calls the tool echoing the intent's `confirmation_target` as the
token. This is convenient for supervised, *reversible* operations (running a
validation test) — and it is **honestly not forge-resistant**: the
"confirmation" is text the model can see and could fabricate. It is also not
single-use — while the flag is on, the echo authorizes every identical call,
so the operator must give a fresh "approved" before any re-call and the mode
suits supervised sessions only, never unattended operation. If in doubt, use
the watcher.

### Layer 3 — the audit trail

Every executed action appends a JSON line to `$F0_GATING_DIR/audit.log`:
`action`, `target`, `actor`, `method` (`token` / `approval` / `chat-confirm`),
and `token_ref` — a 16-hex-char hash reference linking the execution to the
confirmation that authorized it without storing the credential itself. The
trail is local; it is never shipped anywhere.

### The boundary condition

The gate's guarantee holds only when `confirm_action.py` runs in a terminal
**the model cannot drive**. In runtimes where the model has shell access
(Claude Code, opencode), treat the approval CLI — especially `--approve` — as
operator-only, and keep write flags off unless you are supervising. This
limitation is by design and stated rather than papered over. With
`F0_MODEL_BOUNDARY=cloud` the servers refuse every gated write outright; see
[running behind a hosted model](#running-behind-a-hosted-model-opt-in).

## Secrets and redaction

**Isolation.** Each platform reads its own `.env.<platform>` through a distinct
env prefix (`DEFENDER_*`, `ENTRA_*`, …) via `core/auth/`. A server can only
load its own platform's credentials; there is no shared credential store to
bleed across. All `.env*` files are gitignored, and CI runs gitleaks on every
push.

**Redaction.** Every value returned to the agent passes through
`core/redaction/` at the server boundary — the serialized finding, including
error messages. Two mechanisms:

- **Key hints:** any dict key containing `secret`, `password`, `token`,
  `authorization`, `api_key`, `private_key`, `credentials`, `cookie`, … (snake_case
  and camelCase both matched) has its value replaced with `«redacted»`.
- **Value patterns:** strings matching `Bearer …`, JWT (`eyJ…`), or long
  key-shaped tokens are replaced wherever they appear, regardless of key.

Persona renderers re-apply text redaction to their output as defense in depth.
Contract tests assert redaction on success *and* error paths for every server.

**What redaction is not:** a DLP system. It targets credentials and
token-shaped material. Findings still contain the operational security data you
asked for (hostnames, usernames, alert titles) — that is the product. The
privacy guarantee for that data is architectural: it flows only to *your* local
model on *your* infrastructure. Run the tools behind a hosted model and that
guarantee is gone; see [below](#running-behind-a-hosted-model-opt-in).

## Bounded output as a safety property

Unbounded platform dumps are not just a context-window problem — degraded
context silently degrades tool-calling accuracy, which is how a confused model
starts doing the wrong thing (T1/T2). `core/paging/` therefore clamps every
page size (default 25, hard max 100) and emits an explicit "more available"
finding on truncation so the model narrows instead of re-querying. Write-target
arguments are additionally validated by strict bounded-charset checks
(`core/smallmodel/scope_ok`, 1–128 chars) before they ever reach a gate.

## What runs where

| Component | Runs on | Sees credentials | Sees model output | Reachable from network |
|---|---|---|---|---|
| Local model (vLLM/llama.cpp) | your GPU box | no | is the model | your choice (LAN) |
| Agent runtime (Hermes, …) | your workstation | no | yes | no |
| MCP servers (this repo) | your workstation (stdio child of the runtime) | **yes — only its own platform's** | no (they only see tool calls) | no — stdio only |
| `confirm_action.py` watcher | operator's own terminal | no | no | no |
| Security platforms | vendor cloud / your infra | n/a | no | already exposed to you |

## Running behind a hosted model (opt-in)

Everything above assumes the model runs on your own infrastructure. In some
situations, such as a live incident, a hosted frontier model's reasoning may be
worth more to you than keeping the data on the host. The tools work unchanged
under such a model. This mode is for doing that on the record: you give up the
privacy property on purpose, and a local log records what the servers returned
to the model.

**It is not a privacy feature.** Beyond the credential redaction that applies
in every mode, it masks, hides and removes nothing. Host names, user names, IP
addresses, alert titles and every other field in a finding reach the provider
exactly as they would reach a local model.

### The switch

One environment variable, read by every server:

```
F0_MODEL_BOUNDARY=local   # the default, also when unset or empty: everything above holds
F0_MODEL_BOUNDARY=cloud   # tool results will be sent to a hosted model
```

Any other value, including a typing mistake, is treated as `cloud`, the
stricter of the two. The name is about where the model runs, not how capable it
is: a frontier-class model served on your own hardware is `local`.

**The variable is a declaration by you, not detection.** A server cannot tell
which model is calling it. If you point a hosted model at the servers without
setting the variable, you get the default behaviour: no egress log, and writes
governed by the write flags alone. An unset variable, or an empty log, is not
evidence that data stayed on the host.

The variable must be in the environment of the server process. It has no effect
inside a `.env.<platform>` file, because those files only inject their own
platform's `<PLATFORM>_*` keys. The same is true of `F0_EGRESS_DIR` and
`F0_EGRESS_LOG_PAYLOAD` below. Each [runtime guide](../user-guide/README.md)
shows how to set it.

### What `cloud` changes

Three things, all implemented once in `core/`. Tool names, descriptions,
argument schemas and page sizes are the same in both modes, and so is every
finding a tool returns, except a refused write and a withheld result.

1. **Every tool result is logged before it is returned.** `guarded_tool`
   (`core/redaction/boundary.py`), which wraps every registered tool, appends
   one line per call to the egress log described below. Error and degradation
   findings are logged the same way; they leave the host too. If the line
   cannot be written, the result is withheld: the tool returns one posture
   finding instead ("… temporarily unavailable — result withheld, egress log
   not writable"), which carries only the exception's type. That finding is the
   only thing our tools return without a log line. The MCP SDK answers three
   kinds of call itself, outside the wrapper, and none of its answers carries
   platform data. Two of them never reach the tool and so get no line:
   arguments that fail the tool's schema (the error repeats the model's own
   arguments) and an unknown tool name. The third is the other way round: if
   the SDK fails to convert a tool's output, the tool has already run and its
   line is already written, but the model receives only a generic error. So
   when you reconcile a transcript against the log, expect calls of the first
   two kinds to have no line, and a call of the third kind to have a line for
   a result the model never received.
2. **Every gated write is refused, on its first call,** whatever the platform's
   write flag or confirm mode says. The tool returns one `action` finding: the
   action was not taken, and it should be done in the vendor console or from a
   session started without `F0_MODEL_BOUNDARY=cloud`. No platform call is made,
   reads included; no pending request is written; no token or watcher approval
   is consumed. `GatedAction._authorize` refuses as well (`CloudBoundaryDenied`),
   so a script that builds its own `GatedAction` cannot execute either, as long
   as the variable is in that script's environment.
3. **Each server says so at start-up,** in one line on stderr:

   ```
   f0-defender: F0_MODEL_BOUNDARY=cloud - tool output may reach a cloud model; gated writes are refused; every result is logged to /home/you/.f0sectools/egress/egress.log; payload copies are off
   ```

   (`/home/you` stands for your home directory; the server prints the log
   path in full.) For any other value that is not `local`, the line shows the
   value as typed (its first 40 characters) and says it is treated as cloud,
   for example with `F0_MODEL_BOUNDARY=off`:

   ```
   f0-defender: F0_MODEL_BOUNDARY='off' is not local, so it is treated as cloud - tool output may reach a cloud model; gated writes are refused; every result is logged to /home/you/.f0sectools/egress/egress.log; payload copies are off
   ```

   The line ends with whether payload copies (below) are on. Only `1`,
   `true`, `yes` or `on` turn them on; any other value of
   `F0_EGRESS_LOG_PAYLOAD`, including a typing mistake, means off, and this is
   where you see it. Most runtimes hide a stdio
   server's stderr, so this line is for the runtime's logs. It is not what
   makes you aware of the mode; setting the variable is.

The servers still make no outbound call except to the security platforms you
configured. It is the runtime that sends the results to the model provider.

### The egress log

One JSON line per tool call in `$F0_EGRESS_DIR/egress.log` (default
`~/.f0sectools/egress/egress.log`):

| Field | Content |
|---|---|
| `ts` | UTC time the line was written (ISO 8601) |
| `server`, `tool` | which tool ran |
| `args` | the arguments the call was made with, after the standard redaction (a `confirmation_token` is never written in clear) |
| `findings` | how many findings were returned |
| `bytes` | size of the returned list in the canonical form below |
| `sha256` | SHA-256 of the same canonical form |

The directory is created with mode `0700` and the files with mode `0600`.
Missing parent directories (for example `~/.f0sectools` on first use) are
created with the system's default mode, and a directory or log file that
already exists keeps the mode it had. Set `F0_EGRESS_DIR` to an absolute path (a
leading `~` is expanded): a relative one is resolved against the server's
working directory, which the runtime chooses. The log is local
and nothing ships it anywhere. It is a record, not tamper evidence: any process
running as your user, including a hosted model with a shell, can edit or
delete it.

**Partial and empty lines.** If a write fails part-way (a full disk), the
result is withheld, but the part that was written stays in the file as a
partial line. The next line starts on a fresh line, so it is not lost. That
check can also leave an empty line when two servers write at the same moment.
When you read the log, skip empty lines and treat a line that does not parse
as a result that was withheld. If everything but the final newline landed,
the line parses although its result was withheld, and a payload copy, which
is stored before the line is written, can likewise exist for a withheld
result. In every case the log errs towards listing a result that was not
returned, never the reverse.

**Recomputing a hash.** The log hashes the list of findings the tool returned,
not the bytes on the wire. The canonical form is the whole list as compact,
key-sorted UTF-8 JSON, one hash per call. To check a result from a runtime
transcript, save the findings one call returned as a JSON list (here
`findings.json`) and run:

```bash
python - findings.json <<'EOF'
import hashlib, json, sys
findings = json.load(open(sys.argv[1]))          # the list of findings one call returned
body = json.dumps(findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
print(len(body), hashlib.sha256(body).hexdigest())
EOF
```

The two numbers should equal the line's `bytes` and `sha256`. A hash of raw
transcript bytes will not match, because the MCP SDK sends each finding as its
own indented block.

**Keeping the payloads.** By default the log holds only the hash. With
`F0_EGRESS_LOG_PAYLOAD=true` each returned payload is also written, in the
canonical form, to `$F0_EGRESS_DIR/payloads/<sha256>.json`; identical results
share one file. It is off by default because it creates a second store of
sensitive security data on disk. It is the only way to answer "exactly what did
the provider see" after the fact: the hash alone only proves a match against a
copy kept elsewhere. If you turn it on, protect and expire that directory as
you would the platform data itself. With payloads on, a payload that cannot be
written withholds the result in the same way as a log line that cannot.

### What the mode covers, and what it does not

Both guarantees, the log and the write refusal, cover **the MCP tool surface
only**: results the servers return, and gated actions invoked through them.

They do not cover anything a model does through a shell:

- The scripts in `scripts/` (`gen_report.py`, `report_gather.py`,
  `agent_inventory.py`, the `live_smoke_*.py` files) call the tool functions
  directly, not through `guarded_tool`, and some print findings. A hosted model
  that runs one and reads its output receives platform data with no log line.
  A report from `gen_report.py` is stamped "Generated locally by f0_sectools"
  and "all data redacted at source · no external calls". The stamp describes
  the script that built the report, not the session: in a hosted session the
  report's narrative was written by a hosted model from tenant data.
- A model with a shell can unset the variable, start servers its own way, or
  edit the log.

So the log is complete only if the hosted model has no shell, or is denied the
repository's `scripts/`. Denying `scripts/` closes the obvious ways around the
log, not every way: a model with an unrestricted shell can also import the tool
code itself or start a server without the variable. No code in this repository
can prevent that. Use the runtime's own permission rules or sandbox.

### Credentials

The mode does nothing to protect your `.env.<platform>` credential files from a
model that has a shell. A runtime whose model can run commands in the checkout
can read them. Move them out of the checkout into a directory of their own and
point `$F0_SECTOOLS_ENV_DIR` at it (that directory is searched first; a copy
left in the checkout would still be found). Where the runtime has permission
rules, deny the agent `.env*` files and `scripts/confirm_action.py`. Moving the
files keeps them out of the checkout; it is not a barrier against a shell
running as your user. The runtime's rules or sandbox are.

### The agent's identity text

The identity text shipped for each runtime tells the model it runs locally:

- `prompts/f0-sectools-system-prompt.md` (LM Studio, Open WebUI): "You run on
  the operator's own infrastructure with a local model; privacy is the point."
- `integrations/hermes/distribution/SOUL.md` (Hermes) and
  `integrations/pi/AGENTS.md` (pi): "You run on the operator's own
  infrastructure with a local model — privacy is the point."
- The four persona files in `.opencode/agents/` (opencode): "… running on their
  own infrastructure with a local model — privacy is the point."

In a hosted session that sentence is false, and the model may repeat it to you
or write it into a report. For hosted sessions, replace it in the copy your
runtime loads with a sentence that says the model is hosted. The
[runtime guide](../user-guide/README.md) for each of those runtimes names the
copy in its hosted-model section. Claude Code loads none of these files.

### What to require of the provider

Real identities reach the provider in this mode. Use it only where the provider
keeps nothing you send and does not train on it, or where the model is hosted
in your own cloud tenancy. Check this against your own agreement with the
provider. This project makes no statement about any provider's terms.

## Verifying the claims yourself

- `uv run pytest` — contract tests include: gate refuses without flag; gate
  refuses without confirmation; redaction strips secrets on success and error
  paths; pagination bounds hold under large mocked result sets.
- `uv run python scripts/demo_mock_findings.py` — a full tool call offline;
  inspect the redacted output shape.
- `uv run pytest core/tests/test_egress.py core/tests/test_tool_boundary.py core/tests/test_gating.py`
  — the hosted-model mode: with the variable unset nothing changes and no file
  is written; with `cloud` each call writes one line whose hash matches the
  returned payload, an error finding is logged too, a `confirmation_token` is
  never written, an unwritable log withholds the result, and `GatedAction`
  refuses a valid token, a stored approval and a chat-confirm alike, leaving
  the token and the approval unused. The gated tools' own tests
  (`servers/defender-mcp/tests/test_tools.py` and
  `servers/projectachilles-actions-mcp/tests/`) check that in `cloud` a first
  call makes no platform call and writes no pending request, and that a valid
  token stays valid. The code is three short files:
  [`egress/mode.py`](../../core/f0_sectools_core/egress/mode.py),
  [`egress/log.py`](../../core/f0_sectools_core/egress/log.py) and
  [`gating/cloud.py`](../../core/f0_sectools_core/gating/cloud.py).
- Read one file: [`core/f0_sectools_core/gating/actions.py`](../../core/f0_sectools_core/gating/actions.py)
  (~290 lines) is the entire write-path authority.
- Design history: [gating approvals](../superpowers/specs/2026-07-18-gating-approvals-design.md),
  [chat-confirm](../superpowers/specs/2026-07-19-gating-chat-confirm-design.md),
  [small-model safety hardening](../superpowers/specs/2026-07-19-small-model-safety-hardening-design.md).

## Reporting

Found a weakness in any of the above? See [SECURITY.md](../../SECURITY.md) for
how to report it privately.
