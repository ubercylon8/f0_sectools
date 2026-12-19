# FAQ

Answers to the questions evaluators and new operators ask most. Deep dives are
linked throughout; terms are in the [glossary](../reference/glossary.md).

## What is this, in one sentence?

Read-only (plus carefully gated write) MCP tools and portable skills that let
a **small local model** — running entirely on your infrastructure — act as a
security-operations assistant over your own SIEM/XDR, EDR, identity,
vulnerability, and data-security platforms.

## Does any data leave my environment?

Not by default. The model runs locally (vLLM / llama.cpp / Ollama / LM
Studio), the MCP servers run locally, and the only outbound calls are to the
security platforms you configured with your own credentials. No telemetry, no
analytics, no frontier-API dependency. See the [security model](../explanation/security-model.md).
The exception is your choice: if you point a hosted model at the tools, the
runtime sends tool results to its provider (see
[the frontier-model question](#can-i-use-it-with-claude-or-another-frontier-model-instead)).

## Can the AI isolate a host / disable a user / change anything on its own?

No. Of the 64 tools, only six change state, and each requires an operator-set
write flag **and** a per-action human confirmation delivered on a channel the
model cannot read, and is audited locally. Both fail-closed paths are shown in
[this transcript](../../examples/transcripts/gated-run-test.md); the mechanism
is in the [security model](../explanation/security-model.md#gated-write-actions).

## What hardware / model do I need?

A machine that can serve a tool-calling model in the **4–20B** class — Qwen3
4B/8B, GPT-OSS 20B, Gemma 4 — at 8-bit quant. On the measured
[scorecard](../../evals/SCORECARD.md), even 4B models drive every server at or
near 100%. Concrete serving guidance and benchmarks:
[runtime performance](../runtime-performance.md).

## Can I use it with Claude or another frontier model instead?

Yes — any MCP-capable runtime works (Claude Code loads the same skills
natively), and a frontier model drives these tools trivially. The engineering
constraint runs the other way: everything is designed so you *don't need* a
cloud model, which is the privacy point. See
[small-model design](../explanation/small-model-design.md).

If the model is hosted by a provider, you give up that privacy point: tool
results, with real host and user names, go to the provider. Set
`F0_MODEL_BOUNDARY=cloud` in the environment of every server for such a
session. Each tool result is then logged locally before it is returned, and
every gated write is refused. The setting is your declaration; the servers
cannot detect a hosted model, so leaving it unset gives no log at all. The log
covers the MCP tools only, not a model that runs the repository's scripts
through a shell. Read
[running behind a hosted model](../explanation/security-model.md#running-behind-a-hosted-model-opt-in)
first, including what to require of the provider.

## Which platforms are supported today?

Ten live-validated servers: Microsoft Defender XDR, Entra ID, LimaCharlie,
ProjectAchilles (read + gated actions), Intune, Tenable VM, Microsoft
Purview, Microsoft Sentinel, and the AI-agent inventory (Defender + Entra) — [tool reference](../reference/tools/README.md).
Planned (Wazuh, Elastic, Splunk, CrowdStrike, SentinelOne, Sophos, MISP,
TheHive, OpenCTI): see the roadmap table in [CLAUDE.md](../../CLAUDE.md#platform-integrations);
contributions follow the recipe in [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Can I see which hosts run Claude Code, Codex or Copilot?

Yes. The endpoint half of the agent inventory (`list_endpoint_agents`) lists the
AI tools Defender discovers on devices. Each row gives the product and version,
the account that runs it, the device and whether it is a server or a
workstation, whether the tool approves its own actions, the names of the MCP
tool servers it has configured, and when it was last seen. Only devices
onboarded to Defender appear. It needs the `ThreatHunting.Read.All` application
permission.

## Does the agent inventory show what an agent did?

No. It shows presence and configuration: which tools are there and which tool
servers they are set up to use. It does not show which tools were called, which
commands ran or which files were touched. Activity is a hunting question; use
the hunt tools on the Defender server.

## What does the agent inventory not show?

- Devices that are not onboarded to Defender.
- An application that acts as an agent but is not tagged as one in Entra.
- Agents outside Microsoft, unless they sign in through an Entra identity tagged
  as an agent.
- AI used in a browser.
- An agent that runs with a person's own credentials or an API key: it looks
  like that person.
- What an agent did (see above).

## Why only ~6 tools per platform when the vendor API has hundreds?

Deliberate. Small-model tool-selection accuracy drops as the registry grows,
so each server exposes a curated, flat, bounded set — and the
[eval harness](../../evals/README.md) measures that models actually drive them
reliably. The official LimaCharlie MCP server (278 tools) is the
frontier-model alternative; it is intentionally not what this project is.

## Do I need all the platforms configured?

No. Configure one `.env.<platform>` and run just that server. Tools for a
permission you haven't granted return an actionable "grant X" posture finding
instead of failing — partial setups degrade gracefully.

## What licenses / permissions do the Microsoft servers need?

Each server's `.env.<platform>.example` documents the exact Graph application
permissions (read-only, admin consent). Notable: Entra Identity Protection
tools need **Entra ID P2**; Purview DLP/insider-risk content needs Purview
licensing and `AuditLogsQuery.Read.All`. Missing license/permission → graceful
posture finding, not a crash.

## Is my security data safe in the model's context window?

Findings are bounded (default 25/page, max 100), summarized, and redacted
(credentials and token-shaped values stripped) before the model sees them. The
operational data that remains — hostnames, alert titles — goes only to *your*
local model. That is the architectural privacy guarantee; details in the
[security model](../explanation/security-model.md#secrets-and-redaction).

## How is this different from f0_library / ProjectAchilles?

Same F0RT1KA ecosystem, opposite directions: `f0_library` is offensive (EDR
detection testing), **f0_sectools is defensive/operational** (posture, triage,
hunting over your platforms), and ProjectAchilles is the validation platform
both connect to. The
[validation-coverage-loop skill](../../skills/cross-platform/validation-coverage-loop/SKILL.md)
closes the circle: weak techniques → detection coverage → retest.

## What's the license? Can I use it commercially?

Apache 2.0 ([LICENSE](../../LICENSE)). Yes, including commercially, per the
license terms.

## Something's broken / a tool never fires — where do I look?

[Troubleshooting](troubleshooting.md) first; per-runtime quirks in each
[runtime guide](README.md#start-here); if you've found a security issue,
[SECURITY.md](../../SECURITY.md).
