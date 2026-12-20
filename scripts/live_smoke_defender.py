"""Live smoke test for the Defender MCP server against a real tenant.

Usage:
    1. Copy servers/defender-mcp/.env.defender.example to ./.env.defender
       and fill in DEFENDER_TENANT_ID / DEFENDER_CLIENT_ID / DEFENDER_CLIENT_SECRET.
    2. uv run python scripts/live_smoke_defender.py [--crypto-shape]

This calls each read tool against live Microsoft Graph and prints REDACTED
findings. Secrets are never printed. A missing permission/license shows up as a
posture finding (graceful degradation), not a crash.

With --crypto-shape only get_cryptography_inventory runs (all three views) and nothing from
the tenant is printed: per finding, its type, whether it is the summary, and each evidence
key with the kind of its value (number, at-least, not-read, not-computed, text).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
from typing import Any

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


_NUMBER = re.compile(r"(?:.*: )?\d+")
_AT_LEAST = re.compile(r"(?:.*: )?at least \d+")


def _value_kind(value: str) -> str:
    """What kind of value an evidence field holds, never the value."""
    if value == "not read":
        return "not-read"
    if value.startswith("not computed"):
        return "not-computed"
    if _AT_LEAST.fullmatch(value):
        return "at-least"
    if _NUMBER.fullmatch(value):
        return "number"
    return "text"


def crypto_shape_lines(label: str, findings: list[Any]) -> list[str]:
    """One line per finding: its type, whether it is the summary, and each evidence key with
    the kind of its value. No title, name or figure from the platform is in a line."""
    if not findings:
        return [f"{label}: no findings"]
    lines = []
    for f in findings:
        kinds = " ".join(
            f"{e.key}={_value_kind(e.value)}" for e in f.evidence if e.key != "part")
        lines.append(
            f"{label}: {f.finding_type.value} summary={'no' if is_row(f) else 'yes'} [{kinds}]")
    return lines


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


async def main(persona: str | None = None, shape: bool = False) -> None:
    load_platform_env("defender")
    cfg = PlatformConfig.from_env("DEFENDER")  # raises clearly if creds missing
    if shape:
        await crypto_shape(cfg)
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
    args = parser.parse_args()
    asyncio.run(main(args.persona, args.crypto_shape))
