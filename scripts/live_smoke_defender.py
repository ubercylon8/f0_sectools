"""Live smoke test for the Defender MCP server against a real tenant.

Usage:
    1. Copy servers/defender-mcp/.env.defender.example to ./.env.defender
       and fill in DEFENDER_TENANT_ID / DEFENDER_CLIENT_ID / DEFENDER_CLIENT_SECRET.
    2. uv run python scripts/live_smoke_defender.py [--crypto-shape | --incident-shape]

This calls each read tool against live Microsoft Graph and prints REDACTED
findings. Secrets are never printed. A missing permission/license shows up as a
posture finding (graceful degradation), not a crash.

With --crypto-shape only get_cryptography_inventory runs (all three views) and nothing from
the tenant is printed: per finding, its type, whether it is the summary, and each evidence
key with the kind of its value (number, at-least, not-read, not-computed, text).

With --incident-shape only list_incidents and get_incident (on the first incident) run, and
nothing from the tenant is printed either: the summary's fields by kind, yes/no answers about
the counts and the incident's techniques, host ids and account ids, and how long each call took.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import time
from typing import Any

from crypto_shape import crypto_shape_lines
from f0_defender_mcp import crypto, tools
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.paging import is_row
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.renderers import Persona, render_findings

# A harmless, bounded hunting query to validate ThreatHunting.Read.All.
SMOKE_KQL = "DeviceInfo | take 1"


def _show(label: str, findings, persona: str | None = None) -> None:
    print(f"\n=== {label}: {len(findings)} finding(s) ===")
    for f in findings:
        redacted = redact_finding(f).model_dump()
        print(json.dumps(redacted, indent=2, default=str))
    if persona is not None:
        print(f"\n--- {persona} view ---")
        print(render_findings(findings, persona))



async def crypto_shape(cfg: PlatformConfig) -> None:
    async with GraphClient(cfg) as gc:
        for view in ("certificates", "libraries", "platforms"):
            try:
                findings = await crypto.get_cryptography_inventory(gc, view)
            except Exception as e:  # noqa: BLE001 — smoke test: report and continue
                print(f"{view}: error {type(e).__name__}")
                continue
            for line in crypto_shape_lines(view, findings):
                print(line)


_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?")
_SEVERITY_KEYS = ("incidents_high", "incidents_medium", "incidents_low",
                  "incidents_informational", "incidents_other_severity")


def _ev(finding: Any, key: str) -> str:
    return next((e.value for e in finding.evidence if e.key == key), "")


def _yes(flag: bool) -> str:
    return "yes" if flag else "no"


def _kind(value: str) -> str:
    """What kind of value an evidence field holds, never the value."""
    if value.startswith("not read"):
        return "not-read"
    return "number" if value.isdigit() else "text"


def _error(e: Exception) -> str:
    # Not the message: the platform's error text can repeat a filter value back.
    return f"error {type(e).__name__} {getattr(e, 'status', '')}".rstrip()


def _pairs(value: str) -> list[str]:
    """The ids of a `name: id, name: id` field (a trailing `+N more` is not a pair)."""
    return [p.rsplit(": ", 1)[1] for p in value.split(", ") if ": " in p] if value else []


async def incident_shape_lines(gc: Any, timings: dict[str, float] | None = None) -> list[str]:
    """The incident summary's fields by kind, then yes/no answers. No name, id or figure.

    `timings`, if given, receives the seconds each of the two tool calls took.
    """
    timings = {} if timings is None else timings
    started = time.monotonic()
    try:
        found = await tools.list_incidents(gc, severity_min="info", limit=5)
    except Exception as e:  # noqa: BLE001 - a smoke script reports and goes on
        return [f"list_incidents: {_error(e)}"]
    timings["list_incidents"] = time.monotonic() - started
    if not found or is_row(found[0]):
        # A permission, throttling or argument finding comes alone, with no summary.
        return ["list_incidents: no summary (a posture finding came back instead)"]
    summary, rows = found[0], [f for f in found[1:] if is_row(f)]
    kinds = " ".join(f"{e.key}={_kind(e.value)}" for e in summary.evidence if e.key != "part")
    counts = [_ev(summary, k) for k in ("incidents_total", *_SEVERITY_KEYS)]
    read = all(c.isdigit() for c in counts)
    # "other" is the remainder, so the counts always add up when read; what the tenant
    # settles is whether any incident sits outside the four named severities, and
    # whether Graph honoured every severity filter (it did not when they exceed the total).
    lines = [
        f"list_incidents summary: {summary.finding_type.value} [{kinds}]",
        f"every summary count was read: {_yes(read)}",
        "the severity counts exceed the total: "
        + _yes("do not add up" in _ev(summary, "incidents_high")),
        "every incident has one of the four severities: "
        + (_yes(counts[-1] == "0") if read else "not checked"),
    ]
    first = next((f for f in rows if f.finding_type.value == "incident" and f.entity), None)
    if first is None or first.entity is None:
        return [*lines, "get_incident: skipped (no incident row)"]
    started = time.monotonic()
    try:
        detail = await tools.get_incident(gc, first.entity.id)
    except Exception as e:  # noqa: BLE001
        return [*lines, f"get_incident: {_error(e)}"]
    timings["get_incident"] = time.monotonic() - started
    head = detail[0]
    if head.finding_type.value != "incident":
        return [*lines, "get_incident: no incident finding (a posture finding came back)"]
    techniques = [t for t in _ev(head, "techniques").split(", ") if t and "more" not in t]
    shown = {r.id for f in detail[1:] for r in f.references}
    hosts, accounts = _pairs(_ev(head, "host_ids")), _pairs(_ev(head, "account_ids"))
    return [
        *lines,
        f"get_incident techniques listed: {_yes(bool(techniques))}",
        "every technique is a well-formed id: "
        + _yes(all(_TECHNIQUE.fullmatch(t) for t in techniques)),
        "a technique is only on an alert beyond those shown: "
        + _yes(bool(set(techniques) - shown)),
        "every host has a device id: "
        + (_yes("no device id" not in hosts) if hosts else "no hosts"),
        "every account has an object id: "
        + (_yes("no object id" not in accounts) if accounts else "no accounts"),
        "an account has no sign-in name: "
        + _yes(tools._NO_SIGN_IN.strip() in _ev(head, "accounts")),
    ]


async def incident_shape(cfg: PlatformConfig) -> None:
    timings: dict[str, float] = {}
    async with GraphClient(cfg) as gc:
        for line in await incident_shape_lines(gc, timings):
            print(line)
    for name, seconds in timings.items():
        print(f"{name} took {seconds:.1f} s")


async def main(
    persona: str | None = None, shape: bool = False, incidents: bool = False
) -> None:
    load_platform_env("defender")
    cfg = PlatformConfig.from_env("DEFENDER")  # raises clearly if creds missing
    if shape:
        await crypto_shape(cfg)
        return
    if incidents:
        await incident_shape(cfg)
        return
    print(f"Tenant {cfg.tenant_id[:8]}…  client {cfg.client_id[:8]}…  (secrets not shown)")
    async with GraphClient(cfg) as gc:
        for label, coro in [
            ("get_secure_score", tools.get_secure_score(gc)),
            ("list_incidents", tools.list_incidents(gc, severity_min="low", limit=5)),
            ("list_alerts", tools.list_alerts(gc, severity_min="low", limit=5)),
            ("run_hunting_query", tools.run_hunting_query(gc, SMOKE_KQL)),
        ]:
            try:
                _show(label, await coro, persona)
            except Exception as e:  # noqa: BLE001 — smoke test: report and continue
                print(f"\n=== {label}: ERROR ===\n{type(e).__name__}: {e}")

    # get_incident on the first incident list_incidents returns (read-only).
    async with GraphClient(cfg) as gc:
        try:
            first = next(
                (f for f in await tools.list_incidents(gc, severity_min="low", limit=1)
                 if f.entity and f.finding_type.value == "incident"),
                None,
            )
            if first and first.entity:
                _show("get_incident", await tools.get_incident(gc, first.entity.id), persona)
            else:
                print("\n=== get_incident: skipped (list_incidents returned no incident) ===")
        except Exception as e:  # noqa: BLE001 — smoke test: report and continue
            print(f"\n=== get_incident: ERROR ===\n{type(e).__name__}: {e}")

    # ── Gated-write DRY RUN (no device is ever isolated) ──────────────
    from f0_sectools_core.gating.actions import AuditLog, GatedAction, TokenStore

    sec = GraphClient(
        cfg,
        base_url="https://api.security.microsoft.com/api",
        scope="https://api.security.microsoft.com/.default",
    )
    async with sec:
        gate_off = GatedAction(
            "defender.isolate_host", enabled=False,
            audit=AuditLog("audit-logs/actions.log"), token_store=TokenStore(),
        )
        # 1) intent only (no token) — must NOT call the API
        _show("isolate_host INTENT (no token)",
              await tools.isolate_host(sec, gate_off, "smoke-device", "dry run"), persona)
        # 2) flag-off refusal (fake token) — must refuse, no state change
        _show("isolate_host REFUSAL (flag off)",
              await tools.isolate_host(sec, gate_off, "smoke-device", "dry run",
                                       confirmation_token="not-a-real-token"), persona)  # noqa: S106 — dummy refusal token, not a credential
    print("\nDRY RUN complete — no device was isolated.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Live smoke test for the Defender MCP server.")
    parser.add_argument(
        "--persona",
        choices=[p.value for p in Persona],
        default=None,
        help="Also print findings rendered for this persona (raw JSON is always shown).",
    )
    parser.add_argument(
        "--crypto-shape",
        action="store_true",
        help="Run only get_cryptography_inventory and print the shape of its findings, "
             "never a title, name or figure.",
    )
    parser.add_argument(
        "--incident-shape",
        action="store_true",
        help="Run only list_incidents and get_incident and print the shape of their "
             "findings and yes/no answers, never a title, name, id or figure.",
    )
    args = parser.parse_args()
    asyncio.run(main(args.persona, args.crypto_shape, args.incident_shape))
