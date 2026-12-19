# Design: an opt-in boundary for running the tools behind a cloud model

**Status:** approved by the operator on 2026-12-19, with the guarantees scoped
to the MCP tool surface (call 9) and calls 1 to 14 standing as written. Nothing
is built. A builder read it against the code the same day; the answers to that
builder's questions are in the text and listed as calls 9 to 14.
**Date:** 2026-12-19
**Asked for as:** a "frontier model mode" the operator can switch on in
exceptional situations.

## Intent and why

The repo is built so that a small local model can run security operations with
no data leaving the host. The operator wants a second way of working for
exceptional situations, such as a live incident, where a hosted frontier model's
reasoning is worth more than keeping the data on the host.

A frontier model already drives these tools unchanged: the FAQ says so and the
Claude Code runtime guide covers it. So nothing has to be built to make the
switch *work*. What is missing is everything around it:

- Nothing records what was sent. After an incident nobody can say which tool
  results a provider received.
- The write gate is weaker than it looks. Hosted-model runtimes usually give the
  model a shell, and a model with a shell can run `confirm_action.py` itself.
  `CLAUDE.md` already says "keep write flags off" in such runtimes, but only as
  advice.
- The docs promise "nothing leaves the host" with no qualification.

The operator decided on 2026-12-19 that real identities (host names, user names,
IP addresses) may reach the provider in this mode, on the condition that the
provider is under a no-retention contract or the model runs in the operator's own
cloud tenancy. This design therefore does not mask identities.

## What the mode is

One environment variable, read by every server at start-up:

```
F0_MODEL_BOUNDARY=local    # default: today's behaviour, unchanged
F0_MODEL_BOUNDARY=cloud    # tool results will be sent to a hosted model
```

It is named for where the model runs and not for how capable it is, because that
is the only thing the code cares about. A frontier-class model served on the
operator's own hardware stays `local`.

A server cannot tell which model is calling it. The variable is therefore a
**declaration by the operator**, set in the runtime profile that launches the
servers. It is not detection. Pointing a cloud model at the servers without
setting it gives today's behaviour: no log, and writes governed by the write
flags alone. The docs must say this in so many words.

Any value other than `local` (including a typing mistake) is treated as `cloud`,
the stricter of the two.

## What `cloud` changes

Three things. All the logic lives in `core/` (Critical Rule 6). Servers change
only where they call it: the gated tools' call sites and each server's `main()`.

### 1. Every tool result is logged before it is returned

`guarded_tool` in `core/redaction/boundary.py` already wraps every registered
tool. In `cloud` it appends one JSON line per call to
`$F0_EGRESS_DIR/egress.log` (default `~/.f0sectools/egress/`):

| Field | Content |
|---|---|
| `ts` | UTC time of the call |
| `server`, `tool` | which tool ran |
| `args` | the call's arguments, passed through the standard redaction first |
| `findings` | how many findings were returned |
| `bytes` | size of the returned payload in the canonical form below |
| `sha256` | hash of the same form |

The wrapper sees a Python list of findings, not the bytes on the wire: the MCP
SDK sends each finding as its own indented text block plus a structured copy. So
the hash is taken over a **canonical form**: the whole list as compact,
key-sorted UTF-8 JSON, one hash per call. The docs give the recipe for
recomputing it from a runtime transcript (parse the findings, re-serialise the
same way). It will not equal a hash of raw transcript bytes, and the docs say so.

Results that are errors or degradations are logged the same way; they leave the
host too.

If the line cannot be written, the result is **withheld**: the tool returns one
posture finding saying so. In this mode nothing is returned that was not logged
first.

`F0_EGRESS_LOG_PAYLOAD=true` additionally stores the full returned payload beside
each line. It is off by default because it creates a second store of sensitive
data on disk. It is the only way to answer "exactly what did the provider see"
after the fact; the hash alone only proves a match against a copy kept elsewhere.

### 2. Gated writes are refused

In `cloud`, every gated action is refused **on its first call**, whatever the
platform's write flag or confirm mode says. The operator performs the action in
the vendor console, or from a `local` session.

Today a first call never reaches the gate: the tool returns an intent finding and
registers a pending request for the watcher before `GatedAction._authorize` runs
(`servers/defender-mcp/f0_defender_mcp/tools.py`, `_run_machine_action`; four
places in the ProjectAchilles actions tools). A refusal placed only in
`_authorize` would let the operator approve a request that is then refused. So:

- The decision is one helper in `core/gating`. Each gated tool asks it first,
  before argument resolution, before any platform read (the ProjectAchilles
  tools resolve tests, hosts and task lists before the gate today), and before
  any intent or pending request.
- In `cloud` the tool returns one `action` finding built by core: not taken, the
  reason, and where to do it instead. No pending request is written, no token or
  approval is consumed, and no platform call of any kind is made.
- The two server refusal builders that say "set `<PLATFORM>_ALLOW_WRITE=true`
  and retry" are not used for this refusal; that advice would be wrong here.
- `_authorize` refuses as well, so that a script or future tool that skips the
  helper still cannot execute.

### 3. The server says so at start-up

One line on stderr: the boundary is `cloud`, results will leave the host, writes
are refused, and where the log is. It is emitted by a core helper called from
each server's `main()`, not at import, so tests, `gen_docs.py` and scripts that
import a server stay silent. Most runtimes hide a stdio server's stderr, so this
line is for the runtime's logs. It is not what makes the operator aware; setting
the switch is.

## What the mode covers, and what it does not

Both guarantees hold for **the MCP tool surface only**: results returned by the
servers, and gated actions invoked through them.

They do not hold for anything a model does through a shell. The scripts in
`scripts/` (`gen_report.py`, `report_gather.py`, `agent_inventory.py`, the
`live_smoke_*.py` files) call the tool functions directly, not through
`guarded_tool`, and some print findings. A hosted model that runs one and reads
its output receives platform data with no log line. A model with a shell can
also unset the variable. No code in this repo can prevent either.

So the docs for this mode say plainly: the record is complete only if the hosted
model has no shell, or is denied these scripts. Three small things are done
anyway:

- Because `_authorize` refuses in `cloud`, a script that builds its own
  `GatedAction` refuses too whenever the variable is in its environment.
- `scripts/gen_report.py`'s docstring ("nothing leaves the host") is corrected:
  the script sends nothing itself, but what a hosted model reads from it does.
- The `generate-report` skill gains one pitfall line to the same effect. It
  stays one portable skill.

Logging from the scripts is not built.

### What does not change

Tool names, descriptions, argument schemas, the tool list, page sizes and the
content of every finding are byte-identical in both modes. This keeps the
routing evals and the generated reference docs unaffected, and means one tool
surface to maintain.

The servers still make no outbound call except to the configured security
platforms. It is the runtime that sends results to the model provider. The repo
gains no provider SDK and no model API call.

## Switching

- **Shell-launched runtimes (opencode, pi, Hermes):** `F0_MODEL_BOUNDARY=cloud`
  in the environment of the runtime, where the runtime passes its environment to
  the MCP servers it starts; otherwise in each server entry's `env`. The builder
  checks which applies per runtime.
- **Claude Code:** always a hosted model, so its guide sets `cloud` in the
  `claude mcp add` commands and `examples/mcp/claude-code.mcp.json` gains the
  variable in its `env`.
- **`examples/mcp/mcp.json`** (the generic all-servers template) stays unset,
  because a generic client may be local. Its README gains a note: set `cloud`
  when the client's model is hosted.

The variable must come from the process environment. It cannot live in a
`.env.<platform>` file, because `load_platform_env` only injects that platform's
own keys. The docs say so.

No second Hermes distribution and no second `opencode.json` are added.

## Credentials

`cloud` does nothing to protect the `.env.<platform>` files, and cannot: a
runtime whose model has a shell and sits in the checkout can read them. The docs
for this mode tell the operator to keep them outside the agent's reach with
`$F0_SECTOOLS_ENV_DIR`, and to deny the agent `confirm_action.py` and `.env*`
where the runtime has such rules.

## Goals

- One switch, off by default, that an operator can set in seconds.
- A local record of every result the MCP servers returned to a hosted model.
- No write action can run through the MCP servers, or through any `GatedAction`
  that sees the variable, while results are going to a hosted model.
- Docs that describe the mode as what it is: giving up the privacy property on
  purpose, with a record.

## Non-goals

- Masking or replacing identities. A later, stricter value of the same variable
  could add it.
- Larger pages, raw queries, more tools, or anything else that makes a second
  tool surface. Raise the page cap only if a measurement shows it is what slows
  a frontier model down.
- Detecting the model, or choosing between models automatically.
- Sending a prepared case bundle to a model with no tools.

## Anti-goals

- The mode being read as a privacy feature.
- A reader concluding that an unset variable proves the data stayed local.
- A reader concluding that the log is complete when the hosted model has a shell.
- Any safety logic landing in a server (Critical Rule 6).

## Constraints

- With the variable unset or `local`, every tool's output is byte-identical to
  today's, and no file is created.
- The log line's `args` go through `core/redaction` (a `confirmation_token`
  argument must never be written).
- The log is local only, like the gating audit trail (Critical Rule 8's spirit).
- The docs name no vendor's contract terms. They say what to require (no
  retention, no training on the data, or hosting in the operator's own tenancy)
  and leave the operator to check their own agreement.

## Approaches

1. **A declared boundary on the one tool surface (chosen).** Small, lives in
   `core/`, and adds the two things that are missing: a record and a hard stop on
   writes.
2. **A second, richer tool surface for frontier models** (more tools, bigger
   pages, raw queries). Rejected: it doubles what has to be maintained, tested
   and kept safe, and the small-model rules cost a frontier model little.
3. **Escalation without tools:** the local model collects, and one reviewed
   bundle goes to a frontier model. Protects the thesis best, but the frontier
   model cannot ask follow-up questions through the tools, which is where its
   reasoning pays off. Left as a possible later addition.
4. **Identity masking in `cloud`.** Set aside by the operator's decision above.
   It also leaks through free text (alert titles, paths, query rows), so it
   would reduce exposure, not remove it.

## Docs to change

`docs/explanation/security-model.md` (a new section; "nothing leaves the host"
becomes "by default"; the data-exfiltration row of the threat table), `README.md`
(one sentence), `docs/user-guide/faq.md` (the existing frontier-model answer),
`docs/user-guide/runtimes/claude-code.md`, one line each in the other runtime
guides, `CLAUDE.md` (a short section and a Quick Reference row), `CHANGELOG.md`.

## Tests (offline contract tests)

- `local`: output unchanged, no log file.
- `cloud`: one line per call; hash and byte count match the returned payload; an
  error finding is logged too.
- A `confirmation_token` argument does not appear in the log.
- An unwritable log withholds the result.
- A gated action is refused in `cloud` on its first call with the write flag on:
  no intent finding, no pending request, and the fake platform client records no
  call at all, reads included. With a valid token the token is still valid
  afterwards. Same for a stored watcher approval and for chat-confirm.
- `GatedAction.execute` refuses in `cloud` when called directly.
- Importing a server with the variable set prints nothing.
- An unrecognised value behaves as `cloud`.

No model eval is needed: the tool surface does not change.

## Calls made by the designer (the operator can overrule any of them)

1. **All gated writes are refused in `cloud`,** not only chat-confirm. The
   alternative is to keep the watcher and token surfaces, which are safe only
   when the model cannot reach a shell; the server cannot know that.
2. **The log holds a hash by default,** and the full payload only on request.
3. **A failed log write withholds the result.** The alternative, returning it
   anyway with a warning, makes the record optional exactly when it matters.
4. **The mode ships in the public repo,** off by default. People already run
   these tools under hosted models; the mode adds a record and a write stop to
   something that happens anyway.
5. **An unknown value means `cloud`.**
6. **The variable is named `F0_MODEL_BOUNDARY`,** not "frontier mode".
7. **Credential placement is documented, not enforced.**
8. **One pull request.**

Answers to the builder's questions:

9. **The guarantees are scoped to the MCP tool surface,** with the three small
   additions listed under "What the mode covers". Covering the scripts would
   about double the work and still not bind a model with a shell. Confirmed by
   the operator on 2026-12-19.
10. **A gated tool refuses on the first call,** before any platform read.
11. **"None in any server" means no safety logic in a server.** The five gated
    call sites and the ten `main()` functions change to call core.
12. **One hash per call over the canonical form,** not per finding.
13. **The start-up line is for runtime logs,** emitted from `main()`.
14. **Claude Code wiring gets `cloud`; the generic `mcp.json` does not.**

## Left to the builder

- The module's place and name under `core/` and how `guarded_tool` calls it.
- The name and signature of the gating helper, and whether the first-call check
  is folded into one shared entry point for the five call sites.
- How each runtime passes the variable to its servers, checked per runtime.
- Whether the withheld-result finding reuses the report's degradation wording.
- Log file permissions and the payload store's file layout.
- The exact wording of the refusal and the start-up line.
