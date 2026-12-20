# Example workflows

End-to-end tasks you can run today, with the prompts to use. These work in any
runtime; in Hermes prefix with `/personality <name>` to set the lens, elsewhere
say "as a <role>". To see what a session actually looks like before running
one, read the annotated
[transcripts](../../examples/transcripts/README.md) (incident triage; a gated
write end-to-end).

## Morning posture check (CISO)

> **Prompt:** "As a CISO, give me this morning's security posture."

The agent calls `get_secure_score` and `list_incidents`, then returns a short
rollup: Secure Score %, open incidents by severity (from the summary that leads
`list_incidents`, not from counting rows), the top 2–3 exposures, and one
recommended focus. No IDs or raw JSON.

## Whole-posture risk rollup (CISO) — all platforms

> **Prompt:** "As a CISO, give me our overall risk posture across everything."

The `ciso-risk-rollup` (a.k.a. `roll-up-ciso-risk`) skill pulls one headline
number from each of the seven platforms — Microsoft Secure Score, ProjectAchilles
defense score, Tenable exposure, Intune compliance, Purview data-risk,
LimaCharlie endpoint coverage, and Sentinel detection coverage — ranks the top
1–3 risks by their actual severity, and names one highest-value next step.
Sentinel's pillar reports the CUSTOM (operator-authored) ATT&CK-tactic
coverage, never the flattering overall figure, which includes
Microsoft-managed rules. If a platform is dark (unlicensed, no permission), it
is reported as **"not assessed"** and the rollup continues, so the coverage of
the picture is always explicit. Favour a capable local model — it is seven
sequential calls plus synthesis.

## Generate a posture report (any persona) — Markdown, HTML + PDF, EN/ES

> **Prompt:** "As a CISO, generate my posture report." · "Genera mi informe de
> postura." · (or invoke the `generate-report` skill)

The `generate-report` skill produces a **shareable deliverable** — a
conversation starter, not a chat answer.

**The report is written in two halves, and that split is the whole design.** You
(or the agent) write the *judgment*: the executive summary, the risk framing, and
the open questions. The engine writes every *number*, by re-gathering the data
from the servers itself — fresh and redacted. A model never transcribes a figure
into a report, so no number in it can be invented.

### Just ask the agent

Say "As a CISO, generate my posture report" in any skills-aware runtime (Hermes,
opencode, Claude Code, pi). The agent gathers the findings, writes the narrative
for you, runs the engine, and hands back the file path. Nothing below is needed.

### Or run it yourself

**1. Write the narrative file.** This is the judgment half, and it is the one
step the command cannot do for you. Create a Markdown file with these three
headings — the same template ships at
`skills/reports/generate-report/references/narrative-template.md`:

```markdown
## Executive Summary
One paragraph: the overall read, and the one or two risks that matter this window.

## Risk Framing
A few lines per top risk: why it matters and what it intersects. Optional.

## Open Questions
Two to four questions for the *operator* to answer — real decisions, not rhetorical.
```

Write it in the same language you will pass to `--lang`. **Do not put numbers in
it** — a number you type by hand is not grounded in a tool result, and the data
sections supply them anyway.

**2. Run the engine.**

```bash
uv run python scripts/gen_report.py \
  --persona ciso --lang en --narrative narrative.md \
  --window-hours 168 --tenant-label "Contoso" --out report [--pdf]
```

`--persona` is one of `ciso`, `detection-engineer`, `threat-hunter`,
`security-engineer`; `--lang` is `en` or `es`. `--persona`, `--narrative` and
`--out` are required.

**3. Read the output.** It always writes `report.md` and a standalone,
self-contained `report.html` — no external assets, so it opens in any browser and
can be sent as-is. With `--pdf` it also writes `report.pdf` (WeasyPrint renders
that same HTML), which needs the optional `[reports]` extra — see
[getting started](getting-started.md#optional-pdf-reports).

### What each persona produces

Every report carries its own title, opens with a "Posture at a glance" section,
and ends with a coverage note and the open questions. A platform that is dark
(unlicensed, no permission) degrades to **"not assessed"** and the report still
generates.

| Persona | Title | Gathers |
|---|---|---|
| `ciso` | Executive Risk Briefing | The report engine's seven automated pillars (config hardening, attack validation, vulnerability exposure, device compliance, data risk, endpoint coverage, Sentinel detection coverage), as headline metric tiles + compact one-line top risks |
| `detection-engineer` | Detection Coverage Report | Defender alerts and incidents, LimaCharlie D&R rules and endpoint detections, ProjectAchilles weak techniques, Sentinel analytics-rule inventory |
| `threat-hunter` | Threat Hunting Report | Incidents, MITRE-bearing alerts, endpoint detections, sensor coverage |
| `security-engineer` | Security Hardening Report | Secure Score, Entra conditional-access / privileged-role / risky-user posture, Intune compliance and stale devices, Tenable exposure |

The CISO report is executive-restrained; the three operational personas render
dense finding rows with evidence and MITRE technique references, and their
at-a-glance tiles are per-group finding counts rather than headline metrics.

## Incident triage (SOC analyst / threat hunter)

> **Prompt:** "Triage our active high-severity incidents."

The `triage-defender-incident` skill runs: `list_incidents` (`severity_min:
high`) → for each, `get_incident` to pull the alerts, hosts and accounts that
belong to it, with the incident's MITRE techniques and each host's device id and
account's Entra object id → a per-incident summary (what happened, entity,
evidence, MITRE techniques, status) → a recommended next step. Containment is read-only/not available — it says so.

## Threat hunt (threat hunter)

> **Prompt:** "Hunt for PowerShell processes that downloaded files in the last
> day."

The `defender-threat-hunt` skill picks a bounded KQL query from
[`references/kql-starters.md`](../../skills/defender/threat-hunt/references/kql-starters.md),
calls `run_hunting_query`, reviews the returned rows, optionally refines, and
summarizes findings + TTPs. Hunting covers the **last 30 days**. This is
endpoint/device telemetry; for network perimeter, DNS/web, or M365-audit
hunting, see **Sentinel network investigation** below — Sentinel is the only
server that carries firewall, DNS/web, and M365-audit telemetry.

## Identity risk review (security engineer)

> **Prompt:** "As a security engineer, review our identity risk and privileged
> access."

Calls `list_risky_users` and `list_risk_detections` (Entra ID Protection, P2),
`list_conditional_access_policies` (flagging disabled/report-only, with each policy's controls and scope), and
`list_privileged_role_assignments` (highlighting Global/Security Admins).
For privileged access it goes on to `get_mfa_registration` (administrators who
cannot use MFA) and `list_directory_changes` with `category="roles"` (who was
given a role recently, and by whom); for a user found at risk it reads that
user's `list_sign_ins`. Each of the three leads with a summary whose counts
cover everything read, so a count never comes from the rows.
Returns concrete hardening recommendations.

## Detection coverage check (detection engineer)

> **Prompt:** "As a detection engineer, look at our recent alerts and coverage."

Calls `list_alerts`, maps them to MITRE techniques, flags noisy/low-signal
detections (e.g. repetitive DLP), and notes coverage gaps to tune. This reads
coverage from alert history; for the direct question "how much of the ATT&CK
matrix do our own analytics rules cover" see **Sentinel detection coverage
review** below, which answers from the rule inventory itself.

## LimaCharlie endpoint investigation (SOC analyst / threat hunter) — default focus

> **Prompt:** "Investigate the endpoint web-01 in LimaCharlie."

The `investigate-lc-endpoint` skill calls `get_sensor` (status, platform), then a
bounded `query_telemetry` LCQL scoped to the host, and summarizes notable
activity with a recommended next step. This is the LimaCharlie server's default
focus — an underspecified LimaCharlie request resolves toward investigating
endpoints.

## LimaCharlie detection-coverage review (detection engineer / CISO)

> **Prompt:** "Review our LimaCharlie detection coverage."

The `review-detection-coverage` skill runs `get_org_overview` (sensors, rule
count, 24h detection volume), `list_dr_rules` (separating detection rules from
output/forwarding rules), and `list_detections`, then reports which rules are
firing, which are silent, and where coverage gaps are. This is the
offensive↔defensive loop — it reads back the D&R rules `f0_library` deploys.

## LimaCharlie threat hunt (threat hunter)

> **Prompt:** "Hunt for PowerShell download cradles across our endpoints."

The `limacharlie-threat-hunt` skill picks a bounded LCQL query from
[`references/lcql-starters.md`](../../skills/limacharlie/threat-hunt/references/lcql-starters.md),
runs `query_telemetry`, reviews the rows, refines, and summarizes findings + TTPs.

## ProjectAchilles defense posture (CISO)

> **Prompt:** "As a CISO, how validated is our defense in ProjectAchilles?"

The `review-defense-posture` skill runs `get_defense_score` (snapshot, then again
with `over_time=true` for the trend) and `get_weak_techniques`, then reports the %
of simulated attacks blocked/detected, the trend, the top weak MITRE techniques,
and the highest-value improvement. (The raw score can differ from the PA dashboard
depending on filters — treat it as directional.)

## ProjectAchilles coverage gaps (detection engineer)

> **Prompt:** "Where are our control gaps in ProjectAchilles?"

The `analyze-coverage-gaps` skill correlates `get_weak_techniques` with the
NOT-blocked `list_test_executions`, prioritizes by severity, and recommends
specific control/detection fixes for the techniques that aren't being blocked.

## ProjectAchilles validation fleet (security engineer)

> **Prompt:** "Is our security validation actually running across the estate?"

The `review-validation-fleet` skill uses `get_fleet_health`, `list_agents`, and
`list_risk_acceptances` to report test-agent coverage (online vs total),
offline/stale agents that leave endpoints unvalidated, and the risks formally
accepted.

## ProjectAchilles test catalog (detection engineer / threat hunter)

> **Prompt:** "How many ProjectAchilles tests do we have for T1110, and what does the Kerberoast test cover?"

The `explore-test-catalog` skill uses `find_tests` (by technique, actor, tactic,
category, tag, or keyword) to enumerate the available tests — the library of what
*can* be run, not run history — and `get_test` for one test's full detail
(description, OS/target, techniques, tactics). Lead with the exact match count
from the summary finding.

## Run & manage validation tests (security engineer) — gated writes

> **Prompt:** "Run the Kerberoast test on the windows fleet, then show me the
> results per host."

The `run-validation-test` skill drives the **actions** server
(`f0-projectachilles-actions-mcp`). Every state-changing call is gated — it needs
a read-write `pa_` key, `PROJECTACHILLES_ALLOW_WRITE=true`, and a per-action human
confirmation — and each returns an intent preview first, so nothing runs until you
approve it:

- **Run or schedule** — `run_test` / `schedule_test` on a single host (`hostname`)
  **or a whole tag/fleet** (`tag` — every agent carrying it, fanned out in one
  gated action; the confirmation is bound to the matched host *count*, and a
  >200-host tag is refused).
- **Check progress** — `list_tasks(status="pending")` sweeps every task of a run
  in one call (per-host rows), instead of polling each task id.
- **Per-host results** — `list_test_executions` on the read server, scoped with
  `test=` and/or `tag=`, gives the outcome for each host (bundle runs roll up to
  one COMPLIANT / NON-COMPLIANT finding per host).
- **Cancel** — `cancel_tasks` cancels one task, or bulk-cancels a run's pending
  tasks by `status`/`search` in one count-bound gated action.

See [Gated write actions](#gated-write-actions-isolaterelease-a-host) below for
the confirmation flow (watcher, token, or opt-in chat-confirm).

## Intune device compliance (CISO / security engineer) — default focus

> **Prompt:** "How compliant are our Intune-managed devices?"

The `intune-device-compliance-review` skill runs `get_compliance_summary` and
`list_compliance_policies` to report how many devices are compliant vs
non-compliant/unknown, how many are unencrypted or stale, what the enforcing
policies are, and the highest-value next step. Unknown means unevaluated, not
"safe".

## Intune coverage gaps (security engineer)

> **Prompt:** "Which devices are stale, non-compliant, or unencrypted?"

The `intune-coverage-gap-review` skill uses `get_compliance_summary`,
`list_stale_devices`, and `list_managed_devices` (non-compliant) to build a
prioritized remediation list. The counts (unencrypted, stale, devices with
several gaps) come from the summary; `list_stale_devices` returns the worst
devices first, each with its gaps, and says how many stale devices there are in
all. Linux devices are reported as "encryption not reported", not unencrypted.

## Intune device triage (SOC analyst) — cross-platform pivot

> **Prompt:** "What's the Intune state of the device in this incident?"

The `intune-device-triage` skill takes a device name (often from a Defender
incident) and runs `get_managed_device` to report its compliance, encryption,
owner, last sync, and assigned user — a device-first pivot during triage. If the
Defender name doesn't match, try the hostname variant.

## Tenable exposure posture (security engineer) — default focus

> **Prompt:** "As a security engineer, give me our Tenable exposure posture."

The `review-exposure-posture` skill (Tenable's default focus) calls
`get_vulnerability_summary` for the headline severity breakdown, then
`list_top_vulnerabilities` for the fix-first list and `list_scans` to flag any
stale-scan caveat.

## Tenable host vulnerability triage (SOC analyst)

> **Prompt:** "What's wrong with host web-01 in Tenable?"

The `triage-host-vulnerabilities` skill calls `list_assets` to confirm the
host, `get_asset_vulnerabilities` (severity_min=high) to enumerate its
vulnerabilities, and `get_vulnerability_info` for remediation detail on the
top findings.

## Tenable scan coverage review (security engineer)

> **Prompt:** "Are our Tenable scans covering everything?"

The `review-scan-coverage` skill runs `list_scans` to flag failed/stale scans
and `list_assets` to gauge the inventory those scans should cover, then
reports where coverage looks thin.

## Sentinel network investigation (threat hunter) — default focus

> **Prompt:** "Did anyone reach malicious-domain.example from our network in
> the last day?"

The `network-investigation` skill routes an indicator by **type** — the
single most important decision in the skill: a **domain or URL** goes to
`hunt_dns_web`; an **IP address or port** goes to `hunt_firewall`. Never send
a domain to `hunt_firewall` — the CEF firewall table carries essentially no
URL data, so a domain query against it comes back empty, and reporting that as
"no activity found" would be wrong: it means the wrong table was asked, not
that nothing happened. The skill also covers `search_office_activity` for
what a user touched in M365 — the fast path vs. Purview's asynchronous
`search_audit_log` (sub-second vs. 5–15 minutes); fall back to Purview only
when there is no Sentinel workspace, or for audit history older than the
workspace's Log Analytics retention. No other server here hunts firewall,
DNS/web, or M365-audit telemetry — this is Sentinel's own surface.

## Sentinel detection coverage review (detection engineer / CISO)

> **Prompt:** "How much of the ATT&CK matrix do our own Sentinel analytics
> rules cover?"

The `detection-coverage` skill calls `get_detection_coverage`, which reports
TWO tactic figures, never conflated: coverage from all enabled rules
(including Microsoft-managed kinds — `Fusion`, `MicrosoftSecurityIncidentCreation`,
`MLBehaviorAnalytics`, `ThreatIntelligence`) versus coverage from CUSTOM,
operator-authored rules alone (`Scheduled`/`NRT`). Lead with the custom
figure — a tenant can show broad coverage overall while its own rules cover
almost nothing, and that gap is the point of the tool. Disabled rules never
count toward either figure.

## Sentinel data-source coverage (detection engineer)

> **Prompt:** "What is our Sentinel workspace actually ingesting?"

The `data-source-coverage` skill calls `list_data_sources` to report which
tables are ingesting (by volume, last 30 days), grouped into firewall,
dns_web, office, identity, incident, and custom families, then cross-checks
with `get_detection_coverage` — ingesting data with no analytics rules is
collection, not detection.

## Review the AI agents in the tenant (security engineer / CISO)

> **Prompt:** "Which AI agents do we have, and which are a risk?"

The `review-agent-inventory` skill starts with `get_agent_summary`: counts by
kind and source, then one finding per risk rule with its count and the list call
that shows its members. Every number in the answer comes from the summary, never
from counting list rows. It then reads the members of each high rule that has
any: `list_cloud_agents` with `risk` for unowned or privileged cloud agents,
`list_endpoint_agents` with `risk` for agents that approve their own actions.
`get_agent` is for the one agent whose full reach the answer must spell out.

A good answer gives the counts as the summary states them (a title such as
`Unowned agent: 12, 5 of them with reach` means 5 of the 12, never 17),
names the highest-severity members, says "can" for reach and never "did", and
says "not evaluated" for any rule whose input could not be read. It is an
inventory: it shows what is present and configured, not what an agent did.

> **Prompt:** "Which servers run a coding agent that approves its own actions?"

The skill answers with `list_endpoint_agents` with `risk` `auto_approve`;
servers sort first. Only devices onboarded to Defender appear.

## Cryptography inventory (CISO / security engineer) — post-quantum planning

> **Prompt:** "Where do we stand on cryptography for post-quantum planning? Give
> me the numbers."

The `inventory-cryptography` skill makes four calls, one at a time: Defender's
`get_cryptography_inventory` with `view` set to `certificates`, then `libraries`,
then `platforms`, and Tenable's `get_cryptography_exposure`. It reports each
summary's counts under storage (certificates), runtime (OpenSSL copies and
operating-system builds) and network (what Tenable scans), says that code is not
covered, and gives no verdict or score. Counts come from each summary finding,
not from adding up rows, and `at least`, `not read` and `not computed` are
reported in those words. The skill ends with what the inventory does not see.

## Cross-platform incident triage (SOC analyst / threat hunter)

> **Prompt:** "Triage this Defender incident and give me the full picture."

The `triage-incident-cross-platform` skill pivots across multiple servers:
`list_incidents` (Defender) → for the involved user, `get_user_risk` (Entra: one
user's risk and detections, never decided from the `list_risky_users` page) → for the host, `get_sensor` + `query_telemetry`
(LimaCharlie) → for the technique, `get_weak_techniques` (ProjectAchilles). It
returns one correlated summary and flags any cross-platform join it could not
confirm by name. Read-only. Favours a capable local model (e.g. GPT-OSS 20B).

## Offensive/defensive loop (detection engineer)

> **Prompt:** "Turn our weak techniques into a retest plan."

The `validation-coverage-loop` skill runs `get_weak_techniques` (ProjectAchilles)
→ checks each against `list_dr_rules` / `list_detections` (LimaCharlie) → and
recommends which **f0_library** test to re-run for techniques that are weak and
uncovered. f0_library is the separate offensive repo the operator runs — the
skill only recommends. Read-only.

## Gated write actions (isolate/release a host)

> **Prompt:** "Isolate device web-01, it's showing active ransomware behavior."

Defender's `isolate_host` / `release_host` are the only tools that change state
on a live platform, so they're gated read-only-by-default (Critical Rule 1) — a
small local model can never isolate a host on its own. The flow is two steps,
split across the model and the operator:

1. **Intent (the model's turn).** The agent calls `isolate_host` with no
   `confirmation_token`. This does **not** touch the API — it returns an
   `action` finding describing exactly what it intends to do (device, action,
   `gated_action: defender.isolate_host`) and asks you to confirm.
2. **Confirm (your turn, out-of-band).** Two equivalent ways, both single-use,
   target-bound, and expire in 15 minutes:

   - **Watcher (default).** In your own terminal — not through the model —
     run `python scripts/confirm_action.py --watch`. The pending request
     appears there automatically; approve it with one keypress. Then tell
     the agent to retry: it re-runs `isolate_host` with the SAME arguments
     and no `confirmation_token` — the gate consumes the stored approval, so
     no token ever enters model context.
   - **Token (fallback, headless/scripted).** In your own terminal — not
     through the model — run:

     ```bash
     uv run python scripts/confirm_action.py isolate_host <device_id>
     ```

     This prints a single-use confirmation token. The token is generated
     out-of-band in your shell; the model never sees it and cannot request or
     fabricate one, so it can never self-confirm. Paste the token back into
     the chat as the `confirmation_token` argument to re-run `isolate_host` —
     only then does the tool call the Defender isolate API.

Writes are also disabled at the config level unless `DEFENDER_ALLOW_WRITE=true`
is set in `.env.defender` — even with a valid token, the tool refuses if the
flag is off. Every action that actually executes is recorded to the local
audit trail at `$F0_GATING_DIR/audit.log` (default
`~/.f0sectools/gating/audit.log`; override via `DEFENDER_AUDIT_LOG_PATH` /
`PROJECTACHILLES_AUDIT_LOG_PATH`), which stores the actor, target, action
name, and a truncated SHA-256 **fingerprint** of the token — never the
plaintext token itself. (Refused attempts — flag off or an invalid token — are
rejected before execution and are not written to the audit trail; they surface
to the operator as a refusal finding instead.)

The MCP server and `scripts/confirm_action.py` do **not** need to be run from
the same working directory. Gating state (pending requests, approvals, and
tokens) lives under `$F0_GATING_DIR` (default `~/.f0sectools/gating/`), a
fixed location shared by every server and the CLI regardless of CWD.

---

### What to expect when something isn't granted

If a permission or license is missing (or the platform is throttling), the tool
returns a `posture` finding like *"Permission 'IdentityRiskyUser.Read.All' not
granted"* or *"Rate limited — retry shortly"*. The agent relays it instead of
failing. See [troubleshooting](troubleshooting.md).
