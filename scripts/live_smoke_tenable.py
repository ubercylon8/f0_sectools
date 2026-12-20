"""Live smoke test for the Tenable MCP server against a real Tenable VM instance.

Usage:
    1. Copy servers/tenable-mcp/.env.tenable.example to ./.env.tenable and fill in
       TENABLE_ACCESS_KEY and TENABLE_SECRET_KEY.
    2. uv run python scripts/live_smoke_tenable.py [--persona ciso] [--crypto-shape]

Calls each read tool against live Tenable and prints REDACTED findings. Secrets are
never printed. Auth / permission / rate-limit issues show up as posture findings
(graceful degradation), not crashes.

With --crypto-shape only get_cryptography_exposure runs and nothing from the instance is
printed: per finding, its type, whether it is the summary, and each evidence key with the
kind of its value (number, at-least, not-read, not-computed, text).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
from typing import Any

from f0_sectools_core.auth.config import TenableConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.paging import is_row
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.renderers import Persona, render_findings
from f0_tenable_mcp import crypto, tools
from f0_tenable_mcp.client import TenableClient


def _show(label: str, findings, persona: str | None = None) -> None:
    print(f"\n=== {label}: {len(findings)} finding(s) ===")
    for f in findings[:8]:
        print(json.dumps(redact_finding(f).model_dump(), indent=2, default=str))
    if len(findings) > 8:
        print(f"... ({len(findings) - 8} more)")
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


async def main(persona: str | None = None, shape: bool = False) -> None:
    load_platform_env("tenable")
    cfg = TenableConfig.from_env()  # raises clearly if creds missing
    if shape:
        async with TenableClient(cfg) as tio:
            try:
                findings = await crypto.get_cryptography_exposure(tio)
            except Exception as e:  # noqa: BLE001 — smoke test: report and continue
                print(f"exposure: error {type(e).__name__}")
                return
        for line in crypto_shape_lines("exposure", findings):
            print(line)
        return
    print(f"Instance {cfg.base_url}  (api keys not shown)")
    async with TenableClient(cfg) as tio:
        # get an asset id for the per-asset call from the asset list
        assets = await tools.list_assets(tio, limit=1)
        first_asset = assets[0].entity.name if assets and assets[0].entity else "localhost"
        for label, coro in [
            ("get_vulnerability_summary", tools.get_vulnerability_summary(tio)),
            (
                "list_top_vulnerabilities",
                tools.list_top_vulnerabilities(tio, limit=5),
            ),
            ("list_assets", tools.list_assets(tio, limit=5)),
            (
                "get_asset_vulnerabilities",
                tools.get_asset_vulnerabilities(tio, first_asset, limit=5),
            ),
            ("list_scans", tools.list_scans(tio, limit=5)),
        ]:
            try:
                _show(label, await coro, persona)
            except Exception as e:  # noqa: BLE001 — smoke test: report and continue
                print(f"\n=== {label}: ERROR ===\n{type(e).__name__}: {e}")

        try:
            # Derive a plugin_id from the top vulnerabilities, then list its hosts.
            top = await tools.list_top_vulnerabilities(tio, limit=1)
            plugin_id = next(
                (r.id for f in top for r in (f.references or []) if r.type == "tenable_plugin"),
                None,
            )
            if plugin_id:
                _show(
                    "list_vulnerability_assets",
                    await tools.list_vulnerability_assets(tio, plugin_id, limit=5),
                )
        except Exception as e:  # noqa: BLE001 — smoke test: report and continue
            print(f"\n=== list_vulnerability_assets: ERROR ===\n{type(e).__name__}: {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Live smoke test for the Tenable MCP server.")
    parser.add_argument(
        "--persona",
        choices=[p.value for p in Persona],
        default=None,
        help="Also print findings rendered for this persona (raw JSON is always shown).",
    )
    parser.add_argument(
        "--crypto-shape",
        action="store_true",
        help="Run only get_cryptography_exposure and print the shape of its findings, "
             "never a title, name or figure.",
    )
    args = parser.parse_args()
    asyncio.run(main(args.persona, args.crypto_shape))
