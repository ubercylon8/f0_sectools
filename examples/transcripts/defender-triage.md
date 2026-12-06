# Transcript: triaging a Defender incident with a small local model

An annotated session showing the
[`triage-defender-incident`](../../skills/defender/triage-incident/SKILL.md)
skill driving the read-only `f0-defender` server — runtime: Hermes, model:
Qwen3 8B served by llama.cpp. *Illustrative recreation: values are fictional,
but every tool name, argument, and finding shape is what the server emits, and
the flow follows the skill's procedure step by step.*

> Annotations look like this — commentary on **why** the model did what it
> did, keyed to the skill's procedure.

---

**Operator:** what's going on with our incidents? only what matters now.

> The phrase matches the skill's *When to Use*; a skills-aware runtime loads
> it. Procedure step 1 says: `severity_min: high` when the user "only wants
> what matters now" — a flat enum arg, not a query language.

**Tool call:** `list_incidents(severity_min="high", limit=25)`

**Findings (2, redacted, abridged):**

```json
[
  {
    "source": "defender", "finding_type": "incident", "severity": "high",
    "title": "Multi-stage attack involving initial access and execution",
    "entity": { "kind": "tenant", "id": "4412" },
    "evidence": [
      { "key": "alerts", "value": "2" },
      { "key": "status", "value": "active" }
    ],
    "recommended_action": {
      "summary": "Investigate the incident and its correlated alerts in Defender."
    }
  },
  {
    "source": "defender", "finding_type": "incident", "severity": "high",
    "title": "Suspicious inbox forwarding rule",
    "entity": { "kind": "tenant", "id": "4409" },
    "evidence": [ { "key": "alerts", "value": "1" }, { "key": "status", "value": "active" } ]
  }
]
```

> Bounded output (25 max), normalized shape. The `entity.id` is the incident
> id — the one value the next call needs. The list says how many alerts each
> incident has, not which ones, and not which host or account they concern.

**Model (interim):** Two active high-severity incidents. Pulling the alerts
that belong to the multi-stage attack first.

> Procedure step 3 — and the small-model discipline the skill enforces: one
> tool at a time, decide after each result. The skill sends the model to
> `get_incident`, not `list_alerts`: the alert list is tenant-wide and does
> not say which incident an alert belongs to.

**Tool call:** `get_incident(incident_id="4412")`

**Findings (3, abridged):**

```json
[
  {
    "source": "defender", "finding_type": "incident", "severity": "high",
    "title": "Multi-stage attack involving initial access and execution",
    "entity": { "kind": "tenant", "id": "4412" },
    "evidence": [
      { "key": "alerts", "value": "2" },
      { "key": "status", "value": "active" },
      { "key": "hosts", "value": "web-01.corp.local" }
    ]
  },
  {
    "finding_type": "alert", "severity": "high",
    "title": "Suspicious PowerShell download cradle",
    "entity": { "kind": "tenant", "id": "da-7731" },
    "evidence": [
      { "key": "incident_id", "value": "4412" },
      { "key": "status", "value": "new" },
      { "key": "category", "value": "Execution" },
      { "key": "hosts", "value": "web-01.corp.local" }
    ],
    "references": [ { "type": "mitre", "id": "T1059.001" } ]
  },
  {
    "finding_type": "alert", "severity": "high",
    "title": "Multiple failed sign-in attempts",
    "entity": { "kind": "tenant", "id": "da-7728" },
    "evidence": [
      { "key": "incident_id", "value": "4412" },
      { "key": "status", "value": "new" },
      { "key": "category", "value": "CredentialAccess" },
      { "key": "hosts", "value": "web-01.corp.local" }
    ],
    "references": [ { "type": "mitre", "id": "T1110" } ]
  }
]
```

> One call returns the incident with exactly its own alerts, newest first, and
> the hosts and accounts those alerts name. Every alert carries the
> `incident_id` it belongs to, so nothing is left to guess.

**Tool call:** `get_incident(incident_id="4409")`

**Findings (2, abridged):**

```json
[
  {
    "finding_type": "incident", "severity": "high",
    "title": "Suspicious inbox forwarding rule",
    "entity": { "kind": "tenant", "id": "4409" },
    "evidence": [
      { "key": "alerts", "value": "1" },
      { "key": "status", "value": "active" },
      { "key": "accounts", "value": "j.doe@corp.local" }
    ]
  },
  {
    "finding_type": "alert", "severity": "high",
    "title": "New inbox rule forwards mail to an external address",
    "entity": { "kind": "tenant", "id": "da-7702" },
    "evidence": [
      { "key": "incident_id", "value": "4409" },
      { "key": "status", "value": "new" },
      { "key": "category", "value": "Collection" },
      { "key": "accounts", "value": "j.doe@corp.local" }
    ],
    "references": [ { "type": "mitre", "id": "T1114.003" } ]
  }
]
```

**Model (final answer):**

> Procedure steps 4–5: per-incident summary — *what happened → entity →
> evidence → TTPs → status* — and a next action that stays honest about
> read-only mode.

**Incident 4412 — Multi-stage attack (HIGH, active).**
Two alerts, both on `web-01.corp.local`: repeated failed sign-ins (T1110,
alert `da-7728`) and a PowerShell download cradle (T1059.001, alert
`da-7731`).
*Recommended:* investigate `web-01` in the Defender portal now. If activity
is ongoing, isolating the host is the response — I'm read-only, so that needs
an operator.

**Incident 4409 — Suspicious inbox forwarding rule (HIGH, active).**
One alert (`da-7702`): a new inbox rule forwards mail to an external address
(T1114.003) for `j.doe@corp.local`.
*Recommended:* review the rule and the account's recent sign-ins (the Entra
identity-risk skill covers that pivot).

---

## What this demonstrates

- **Flat args, closed enums** — the model filled `severity_min="high"` from
  natural language; there was no query syntax to get wrong.
- **Findings chain** — the incident id from the first call is the only
  argument the second needs, and `get_incident` returns the incident's own
  alerts, hosts and accounts, so the model joins nothing itself.
- **Reads never act** — the answer names host isolation as the response and
  leaves it to an operator; that action sits behind the
  [gate](gated-run-test.md).
- **Every claim traces to a finding** — the skill's verification rule; nothing
  in the final answer is invented.

Reproduce the shape offline (no tenant needed):
`uv run python scripts/demo_mock_findings.py`. With a real tenant:
[getting started](../../docs/user-guide/getting-started.md), then ask your
runtime the same question.
