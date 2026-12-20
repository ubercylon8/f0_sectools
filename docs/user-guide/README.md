# f0_sectools User Guide

How to **use** f0_sectools — connect its read-only security tools to a local
model through the agent platform of your choice, and drive them with skills and
role personas.

> **This is a living guide.** It grows with the software. When a platform
> integration, server, skill, or persona is added, update the matrix below and
> add the relevant runtime/workflow page. Keep it accurate over comprehensive.

## What you get

Read-only AI tooling over your own security platforms, running on **your**
infrastructure with a **local open-weights model** (GPT-OSS, Gemma 4, Qwen3).
By default, nothing leaves the host; if you run the tools behind a hosted model
instead, tool results leave it on purpose
([running behind a hosted model](../explanation/security-model.md#running-behind-a-hosted-model-opt-in)).
All ten servers (including the ProjectAchilles
gated actions and the AI-agent inventory) are live-validated today — see the support matrix below.

## Start here

1. **[Getting started](getting-started.md)** — prerequisites, checkout, install,
   credentials, and a first verification. Do this once; every runtime needs it.
2. Pick your runtime:
   - **[Hermes Agent](runtimes/hermes.md)** — recommended; skills-aware, native
     MCP, personas.
   - **[LM Studio](runtimes/lm-studio.md)** — turnkey desktop app (model + MCP +
     chat).
   - **[Open WebUI](runtimes/open-webui.md)** — web UI (needs the `mcpo` bridge).
   - **[Claude Code](runtimes/claude-code.md)** — terminal agent (skills + MCP);
     `claude-f0` switches f0_sectools on for one session.
   - **[pi](runtimes/pi.md)** — minimal terminal harness (skills + personas; MCP
     via the `pi-mcp-extension` bridge).
   - **[opencode](runtimes/opencode.md)** — terminal agent (native MCP + native
     skills; wiring ships in-repo — just run it from the checkout).
   - Generic vLLM/llama.cpp + any MCP client → see
     [running with local models](../running-with-local-models.md).
3. **[Using skills & personas](using-skills-and-personas.md)** — what the
   playbooks and the four role lenses do.
4. **[Prompting](prompting.md)** — how to phrase requests so a small local model
   reliably drives the tools (matters a lot — read this).
5. **[Workflows](workflows.md)** — example end-to-end tasks (posture, triage,
   hunt) with the prompts to use; annotated real-flow
   [transcripts](../../examples/transcripts/README.md) show what a session
   looks like. For a ready-made list, see
   **[Questions a CISO can ask today](ciso-questions.md)**: 29 questions mapped
   to the tools that answer them.
6. **[Gated actions](gated-actions.md)** — enabling write actions, running
   the approval watcher, and reading the audit trail (only if you need
   writes; everything is read-only until you do this).
7. **[Troubleshooting](troubleshooting.md)** — throttling, missing permissions,
   tools not firing — and the **[FAQ](faq.md)** for evaluator questions
   (privacy, hardware, licensing).

## Support matrix (living — update as the project grows)

### Security platforms (servers)

| Platform | Server | Status | Tools |
|----------|--------|--------|-------|
| Microsoft Defender XDR | `f0-defender-mcp` | ✅ live-validated | secure score, incidents, alerts, hunting (KQL), guided hunt, cryptography inventory (certificates, OpenSSL copies, operating systems) |
| Microsoft Entra ID | `f0-entra-mcp` | ✅ live-validated | risky users*, risk detections*, conditional access, privileged roles, MFA registration, directory changes, sign-ins |
| LimaCharlie | `f0-limacharlie-mcp` | ✅ live-validated | org overview, sensors (tag filter), D&R rules, detections, LCQL telemetry (incl. user activity + per-user filtering) |
| ProjectAchilles | `f0-projectachilles-mcp` | ✅ live-validated | defense score, score trend, weak techniques, test results, risk acceptances, agents, fleet health |
| Microsoft Intune | `f0-intune-mcp` | ✅ live-validated | managed devices, compliance summary, stale devices, compliance policies, config profiles |
| Tenable Vulnerability Management | `f0-tenable-mcp` | ✅ live-validated | vulnerability summary, top vulnerabilities, assets, asset vulnerabilities, vulnerability info, scans, plugin affected-hosts, cryptography exposure (hosts per weak-cryptography check) |
| ProjectAchilles (actions) | `f0-projectachilles-actions-mcp` | ✅ live-validated | gated `run_test` / `schedule_test` on a single host **or a whole tag/fleet**, `set_schedule_status`, `cancel_tasks` (single task or bulk status/search filter); reads `list_schedules`, `get_task_status`, `list_tasks` (needs a read-write `pa_` key + `PROJECTACHILLES_ALLOW_WRITE=true`; driven by the `run-validation-test` skill, alongside the other ProjectAchilles skills) |
| Microsoft Purview | `f0-purview-mcp` | ✅ live-validated | DLP alert summary + list, insider-risk alerts, sensitivity labels, unified-audit search (async two-phase) — needs `AuditLogsQuery.Read.All`; DLP/IRM content needs Purview licensing |
| AI agents (Defender + Entra) | `f0-agents-mcp` | ✅ live-validated | agent summary, AI tools on devices, cloud agent identities, one agent with its full reach — needs `.env.agents` (see its `.env.agents.example` for the permissions) |
| Microsoft Sentinel | `f0-sentinel-mcp` | ✅ live-validated | data sources (ingest by volume), firewall/DNS/web hunt, M365 audit search, incident queue (MITRE tactics), detection coverage (custom vs. Microsoft-managed rules), custom KQL — needs **Log Analytics Reader**; `get_detection_coverage` additionally needs **Microsoft Sentinel Reader** and degrades gracefully without it |

\* Identity Protection tools require Entra ID **P2** + the relevant Graph
permissions; otherwise they return a graceful "permission/throttled" finding.

### Agent runtimes

| Runtime | Skills | Personas | MCP transport | Guide |
|---------|--------|----------|---------------|-------|
| Hermes Agent | ✅ native | ✅ `/personality` | stdio | [hermes.md](runtimes/hermes.md) |
| pi | ✅ native | ✅ prompt templates | stdio via `pi-mcp-extension` | [pi.md](runtimes/pi.md) |
| Claude Code | ✅ native | via prompt | stdio | [claude-code.md](runtimes/claude-code.md) |
| LM Studio | ➖ system prompt | ➖ prompt modes | stdio | [lm-studio.md](runtimes/lm-studio.md) |
| Open WebUI | ➖ system prompt | ➖ prompt modes | HTTP via `mcpo` | [open-webui.md](runtimes/open-webui.md) |
| opencode | ✅ native | ✅ agent files | stdio | [opencode.md](runtimes/opencode.md) |

✅ native skill system · ➖ no skill system → use the portable prompt in
[`prompts/`](../../prompts/).

### Personas

CISO · threat hunter · detection engineer · security engineer — see
[using skills & personas](using-skills-and-personas.md).
