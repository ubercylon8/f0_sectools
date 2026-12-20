# f0-defender-mcp

[Model Context Protocol](https://modelcontextprotocol.io) server for
**Microsoft Defender XDR**, built on `f0-sectools-core`. Read tools by default,
plus two **gated write actions** (host isolate/release) that are disabled unless
explicitly enabled and human-confirmed.

## Read tools

| Tool | Graph endpoint | Permission |
|------|----------------|------------|
| `get_secure_score` | `/security/secureScores` | `SecurityEvents.Read.All` |
| `list_incidents` | `/security/incidents` | `SecurityIncident.Read.All` |
| `get_incident` | `/security/incidents/{id}` (`$expand=alerts`) | `SecurityIncident.Read.All` |
| `list_alerts` | `/security/alerts_v2` | `SecurityAlert.Read.All` |
| `run_hunting_query` | `/security/runHuntingQuery` | `ThreatHunting.Read.All` |
| `hunt` | `/security/runHuntingQuery` (guided — the server builds the KQL from a `category` + `indicator`) | `ThreatHunting.Read.All` |
| `get_cryptography_inventory` | `/security/runHuntingQuery` (fixed queries; `view` picks `certificates`, `libraries` or `platforms`) | `ThreatHunting.Read.All` |

`get_cryptography_inventory` gives current-state counts for post-quantum planning in
three views: `certificates` (weak, SHA-1 and long-lived certificates on Windows devices),
`libraries` (OpenSSL copies by version) and `platforms` (operating systems by the TLS they
can negotiate). The `certificates` view needs the Defender Vulnerability Management add-on or
standalone plan, or Defender for Servers Plan 2 (the `DeviceTvmCertificateInfo` table); without
it the tool says so rather than reporting none found. The `libraries` view reads the software
inventory, which is in the core plan; it counts devices by the OpenSSL versions they hold (1.x,
3.0 to 3.4, 3.5 or later) and lists the folders where 1.x copies sit. A folder under a profile
root it recognises (`Users`, `Documents and Settings` or `home`, in any case and with either
slash) never carries the account name; a profile redirected to another folder is not
recognised, so its folder row can then carry its second segment. The `platforms` view counts
devices seen in the last seven days by the TLS their Windows build's built-in TLS can negotiate
(no TLS 1.3, TLS 1.3 without hybrid groups, hybrid-capable, not classified), with the
internet-facing count for each; applications that ship their own TLS library are not covered,
and whether hybrid groups are switched on is not checked.

`list_incidents` leads with a summary of the incidents in the state asked (open by
default): the total and the count per Defender severity, from Defender's own counts and
not from the page, so they hold whatever `severity_min` and `limit` the rows use. Defender
has no critical severity; a row marked critical is a high-severity incident with more than
three alerts and is counted under high. `get_incident`'s incident finding carries the MITRE
`techniques` of every alert of the incident, `host_ids` (each host with its Defender device
id, the id `isolate_host` takes) and `account_ids` (each account with its Entra object id,
which `get_user_risk` accepts); an account with no sign-in name is marked as such.

Every tool returns `f0_sectools_core` findings and is **permission-aware**: if a
permission is not granted, the tool returns a posture finding naming the missing
permission instead of failing.

## Gated write actions

| Tool | API call | Permission |
|------|----------|------------|
| `isolate_host` | `POST /machines/{device_id}/isolate` | `Machine.Isolate` (WindowsDefenderATP, on `api.security.microsoft.com`) |
| `release_host` | `POST /machines/{device_id}/unisolate` | `Machine.Isolate` (WindowsDefenderATP) |

These change state on a live tenant, so they are **read-only-by-default and
gated** through `core/gating` (see the repo CLAUDE.md → *Gated Write Actions*):

1. **Disabled unless enabled** — the action is unavailable unless
   `DEFENDER_ALLOW_WRITE=true` is set in `.env.defender`.
2. **Intent first** — call the tool **without** `confirmation_token` and it
   returns the *intended* action as a finding (which device, what it will do) —
   it does **not** execute.
3. **Human confirmation** — the operator approves it out-of-band with
   `python scripts/confirm_action.py --watch` (one keypress), or passes a
   single-use token from `python scripts/confirm_action.py isolate_host
   <device_id>` (`--platform` defaults to `defender`). The agent then repeats
   the identical call.
4. **Execute + audit** — on a valid confirmation the action runs and is written
   to the local audit trail (actor, target, method). No confirmation → no
   execution.

A small local model can never isolate a host on its own: the write flag plus the
out-of-band human confirmation is the hard stop.

## Configuration

Copy `.env.defender.example` to `.env.defender` and fill in the app-registration
credentials. The example file documents the required read permissions, the
`Machine.Isolate` write permission, and the `DEFENDER_ALLOW_WRITE` flag (default
`false`).

## Run

```bash
uv run f0-defender-mcp   # stdio MCP server
```

## Reference & validation

Full parameter details:
[generated tool reference](../../docs/reference/tools/defender.md); gated-write
operator walkthrough:
[gated actions guide](../../docs/user-guide/gated-actions.md).

✅ Live-validated against a real tenant:

```bash
uv run python scripts/live_smoke_defender.py
```

Skills: `triage-defender-incident` (default focus),
`defender-posture-summary`, `defender-threat-hunt` — see the
[skills catalog](../../docs/reference/skills.md#defender).
