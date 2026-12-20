# f0_sectools — Security-Operations Tools & Skills for Local AI Agents

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)
[![CI](https://github.com/ubercylon8/f0_sectools/actions/workflows/ci.yml/badge.svg)](https://github.com/ubercylon8/f0_sectools/actions/workflows/ci.yml)

**f0_sectools** connects AI agents to your security platforms — SIEM/XDR, EDR, identity, vulnerability management — so a **SOC analyst, security engineer, threat hunter, or CISO** can understand posture, assess risk, and decide the next action. It is built to run with **small, open-weight models on your own infrastructure** — no telemetry, no security data leaving the host, no frontier cloud API. If you choose to run the tools behind a hosted model anyway, set `F0_MODEL_BOUNDARY=cloud`: the data then leaves the host on purpose, each MCP tool result is logged locally first, and gated writes are refused ([running behind a hosted model](docs/explanation/security-model.md#running-behind-a-hosted-model-opt-in)).

> **Naming:** `f0_sectools` is the software; **F0RT1KA** is the parent brand. It is part of the [ProjectAchilles](https://projectachilles.io/) ecosystem and the defensive counterpart to `f0_library` (offensive EDR detection testing).

## What works today

Ten MCP servers, all **live-validated against a real tenant**, exposing read tools (and, for Defender and the ProjectAchilles actions server, gated write actions):

| Server | Status | Tools | What it reads |
|---|---|---|---|
| `f0-defender-mcp` | ✅ live-validated | 9 (7 read + 2 gated) | secure score, incidents, one incident with its alerts, alerts, hunting (KQL), guided hunt, cryptography inventory (certificates, OpenSSL copies, operating systems); gated `isolate_host` / `release_host` |
| `f0-entra-mcp` | ✅ live-validated | 8 | risky users, one user's risk, risk detections, conditional access, privileged roles, MFA registration, directory changes, sign-ins |
| `f0-limacharlie-mcp` | ✅ live-validated | 6 | org overview, sensors, sensor detail, D&R rules, detections, LCQL telemetry |
| `f0-projectachilles-mcp` | ✅ live-validated | 8 | defense score, weak techniques, test executions, risk acceptances, agents, fleet health, test-catalog search, test detail |
| `f0-intune-mcp` | ✅ live-validated | 6 | managed devices, compliance, stale devices, policies, config profiles |
| `f0-tenable-mcp` | ✅ live-validated | 8 | vuln summary, top vulns, assets, per-asset vulns, plugin info, scans, plugin affected-hosts, cryptography exposure (hosts per weak-cryptography check) |
| `f0-purview-mcp` | ✅ live-validated | 6 | DLP alert summary + alerts, insider-risk alerts, sensitivity labels, unified-audit search (async two-phase) |
| `f0-projectachilles-actions-mcp` | ✅ live-validated | 7 (3 read + 4 gated) | list schedules, task status, list tasks; gated `run_test` / `schedule_test` (a single host **or a whole tag/fleet**) / `set_schedule_status` / `cancel_tasks` (one task or a bulk filter) |
| `f0-sentinel-mcp` | ✅ live-validated | 7 | data sources, firewall/DNS/web hunt, M365 audit search, incidents (MITRE tactics), detection coverage, custom KQL |
| `f0-agents-mcp` | ✅ live-validated | 4 | AI-agent inventory: summary of risk rules, AI tools found on devices, cloud agent identities, one agent with its full reach |

**69 registered tools** ([full tool reference](docs/reference/tools/README.md) — generated from code, drift-guarded in CI). Plus a shared `core/` (findings schema, redaction, auth, pagination, gating, persona renderers), 32 portable [agentskills.io](https://agentskills.io) skills, four role personas, a Hermes integration, and a small-model eval harness.

**Persona posture reports** — the `generate-report` skill (+ `scripts/gen_report.py`) turns gathered findings into a shareable deliverable in **English or Spanish**: **Markdown and a standalone, self-contained HTML page** every time, plus an optional **PDF**. An executive briefing for the CISO, or a dense operational report (with evidence + MITRE) for the other personas, ending with open questions for the operator. The agent writes the judgment; the engine re-gathers and writes every number, so no figure is ever transcribed by a model. Grounded in real, redacted data and produced entirely on the host. See [how to generate one](docs/user-guide/workflows.md#generate-a-posture-report-any-persona--markdown-html--pdf-enes).

## For security teams

- **Read-only by default.** Every platform query is read-only. Any state-changing action (isolate a host, disable a user, close an incident) is **gated** behind an explicit config flag **and** a fresh single-use human confirmation token, and is audited. A local model can never trigger one alone. Defender's `isolate_host` / `release_host` are the working example.
- **Privacy by construction.** Per-platform `.env` credentials are never logged, never sent to the model, never leave the host. All output — including error paths — is redacted before it reaches the agent.
- **One evidence base, four altitudes.** Every tool returns a normalized [findings schema](CLAUDE.md#the-findings-schema), rendered per audience: tactical triage (SOC analyst), config fixes (security engineer), hunting timelines (threat hunter), or risk rollups (CISO).

See the **[User Guide](docs/user-guide/README.md)** for per-runtime setup (Hermes, pi, LM Studio, Open WebUI, Claude Code), skills, personas, and example workflows.

## For local-AI builders — the differentiator

Small local models are now genuinely good at tool calling, but their reliability degrades with complex schemas, too many tools, and oversized payloads. Every tool here is designed against that: **flat argument schemas, short closed enums, ≤ ~8 tools per server, bounded/paginated output.** And we **measure** it so it can't silently erode.

On the tool-calling [**scorecard**](evals/SCORECARD.md) (last full sweep 2026-07-13, when the registry held 34 tools across six servers), **five of the seven tested models drive every server at 100%/100%** (tool-selection / argument-filling). The two exceptions are narrow: Gemma 4 12B declines Defender's gated `isolate_host`/`release_host` writes, and Gemma 4 E4B has a low-confidence ProjectAchilles dip. The hard test — every server's tools **registered at once** — is driven at up to **100%** (Qwen3.5), with every tested model ≥ 90%. Tools and servers added since that sweep (Defender guided hunt, the ProjectAchilles catalog and actions tools, Tenable assets, Purview, Sentinel) are pending the next scorecard pass.

- [`evals/SCORECARD.md`](evals/SCORECARD.md) — the full model × server matrix and findings.
- [`docs/runtime-performance.md`](docs/runtime-performance.md) — choosing a runtime & model: Ollama vs vLLM vs llama.cpp benchmarks and deployment guidance.

### See it work (no live platform, no GPU)

A model asks "what are our worst vulnerabilities?" → the agent selects
`list_top_vulnerabilities(severity_min="high")` → the server returns a redacted,
normalized finding. Reproduce with `uv run python scripts/demo_mock_findings.py`:

```json
[
  {
    "schema_version": "1.0",
    "source": "tenable",
    "finding_type": "misconfig",
    "severity": "critical",
    "title": "Tenable: Apache Log4j Remote Code Execution (Log4Shell) (plugin 155999)",
    "entity": {
      "kind": "rule",
      "id": "155999",
      "name": "Apache Log4j Remote Code Execution (Log4Shell)"
    },
    "evidence": [
      {
        "key": "affected_hosts",
        "value": "12"
      },
      {
        "key": "cvss",
        "value": "10.0"
      }
    ],
    "recommended_action": {
      "summary": "Review affected hosts and remediate; see get_vulnerability_info for the fix.",
      "gated_action": null,
      "confidence": "medium"
    },
    "references": [
      {
        "type": "tenable_plugin",
        "id": "155999",
        "url": null
      }
    ],
    "observed_at": null
  }
]
```

Full walkthrough: [docs/demo.md](docs/demo.md).

## Quickstart

```bash
# 1. Clone and install the workspace (core + every server, editable)
git clone https://github.com/ubercylon8/f0_sectools.git
cd f0_sectools
uv sync --all-packages

# 2. Configure one platform (credentials stay on your host, gitignored)
cp servers/tenable-mcp/.env.tenable.example .env.tenable   # then fill in values

# 3. Run the contract tests (offline, no platform needed)
uv run pytest

# 4. Point a local model at a server's tools and measure callability
uv run python -m evals.run --server tenable \
    --base-url http://localhost:11434/v1 --model qwen3 --runs 3
```

Full setup — prerequisites, every platform's required permissions, and a first live verification — is in [Getting Started](docs/user-guide/getting-started.md).

## Architecture

A shared `core/` library holds every cross-cutting and safety-critical concern — findings schema, redaction, auth, pagination, gating, persona renderers. Each server is a **thin adapter** that knows only its platform's API and tool definitions and imports the rest from `core/`. This keeps the safety guarantees enforceable in one auditable place.

```mermaid
flowchart TB
    subgraph model["Local model (private, on your infra)"]
      LM["GPT-OSS · Qwen3 · Gemma 4 · Granite<br/>served via vLLM / llama.cpp / Ollama"]
    end
    subgraph runtime["Agent runtime"]
      RT["Hermes · pi · Claude Code · LM Studio<br/>skills + personas"]
    end
    subgraph servers["Thin MCP servers (read-only + gated writes)"]
      D["defender"]
      E["entra"]
      L["limacharlie"]
      P["projectachilles<br/>+ actions"]
      I["intune"]
      T["tenable"]
      U["purview"]
      S["sentinel"]
      A["agents"]
    end
    subgraph core["core/ — shared, safety-critical (imported by every server)"]
      C["findings schema · redaction · auth<br/>pagination · gating + audit · renderers"]
    end
    subgraph platforms["Your security platforms"]
      API["Defender · Entra · LimaCharlie · ProjectAchilles<br/>Intune · Tenable · Purview · Sentinel"]
    end

    LM <--> RT
    RT <-->|MCP stdio| servers
    D & E & L & P & I & T & U & S & A --> C
    servers -->|redacted findings| RT
    servers <-->|credentials never leave host| API
```

> Full architecture and the shared-core rule: [docs/explanation/architecture.md](docs/explanation/architecture.md).
> The trust story — threat model, gating, redaction, audit: [docs/explanation/security-model.md](docs/explanation/security-model.md).

See the [documentation hub](docs/README.md) for all docs, and [CLAUDE.md](CLAUDE.md) for the house rules.

## Roadmap (planned platforms)

Not yet built — contributions welcome (see [CONTRIBUTING.md](CONTRIBUTING.md)):

- **SIEM/XDR:** Wazuh, Elastic/OpenSearch, Splunk
- **EDR:** CrowdStrike, SentinelOne, Sophos
- **Threat intel & IR:** MISP, TheHive/Cortex, OpenCTI

## Repository layout

```
core/          Shared package: findings schema, redaction, auth, paging,
               small-model helpers, gated-action machinery, persona renderers.
servers/       One thin MCP server per platform (imports core).
skills/        Portable agentskills.io playbooks (Hermes, Claude Code, …).
integrations/  Runtime-specific wiring (e.g. Hermes config + personas).
prompts/       Portable system prompts for non-skill UIs (LM Studio, Open WebUI).
evals/         Small-model tool-calling evaluation harness + scorecard.
docs/          User guide, runtime performance, architecture.
CLAUDE.md      Build guide / house rules for agents working in this repo.
```

## Contributing & security

- [CONTRIBUTING.md](CONTRIBUTING.md) — ground rules and the "add a platform server" recipe.
- [SECURITY.md](SECURITY.md) — authorized-use guidance and how to report a vulnerability.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards.

## License

Apache License 2.0 — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
