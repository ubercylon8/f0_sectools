"""Live smoke test for the Intune MCP server against a real tenant.

Usage:
    1. Copy servers/intune-mcp/.env.intune.example to ./.env.intune and fill in
       INTUNE_TENANT_ID / INTUNE_CLIENT_ID / INTUNE_CLIENT_SECRET (an Entra app with
       DeviceManagementManagedDevices.Read.All + DeviceManagementConfiguration.Read.All).
    2. uv run python scripts/live_smoke_intune.py [--shape]

Calls each read tool against live Microsoft Graph and prints REDACTED findings.
Secrets are never printed. A missing permission/license shows up as a posture finding
(graceful degradation), not a crash.

With --shape nothing from the tenant is printed: no title, no name, no figure. The
compliance summary becomes one line naming each field and the kind of value it holds,
followed by yes/no answers about what the mocks could not settle (was the device list
read whole, does its count equal the platform's own compliance counts, is the stale list
worst first with a total) and how long the two reads took. Use it when the output will be
read by someone, or something, that should not see tenant data.
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from f0_intune_mcp import tools
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.paging import is_row
from f0_sectools_core.redaction.redact import redact_finding

_NUMBER = re.compile(r"\d+")
_AT_LEAST = re.compile(r"at least \d+")
_SIX = ("devices_compliant", "devices_noncompliant", "devices_in_grace_period",
        "devices_unknown", "devices_error", "devices_conflict")


def _value_kind(value: str) -> str:
    """What kind of value an evidence field holds, never the value."""
    if value == "not read":
        return "not-read"
    if _AT_LEAST.fullmatch(value):
        return "at-least"
    if _NUMBER.fullmatch(value):
        return "number"
    return "text"


def _error(e: Exception) -> str:
    # Not the message: the platform's error text can repeat a filter value back.
    return f"error {type(e).__name__} {getattr(e, 'status', '')}".rstrip()


def _ev(finding: Any, key: str) -> str:
    return next((e.value for e in finding.evidence if e.key == key), "")


def _yes(flag: bool) -> str:
    return "yes" if flag else "no"


async def shape_lines(gc: Any, now: datetime | None = None) -> list[str]:
    """The summary's fields by kind, then short answers. No title, name or figure."""
    now = now or datetime.now(UTC)
    try:
        summary = (await tools.get_compliance_summary(gc, now=now))[0]
    except Exception as e:  # noqa: BLE001 - a smoke script reports and goes on
        return [f"get_compliance_summary: {_error(e)}"]
    kinds = " ".join(f"{e.key}={_value_kind(e.value)}" for e in summary.evidence)
    state = _ev(summary, "device_list")
    lines = [
        f"get_compliance_summary: {summary.finding_type.value} [{kinds}]",
        f"device list: {'cut' if state.startswith('cut') else state or 'no such field'}",
    ]
    in_list = _ev(summary, "devices_in_list")
    if state == "complete":
        six = [_ev(summary, k) for k in _SIX]
        same = all(v.isdigit() for v in six) and in_list == str(sum(int(v) for v in six))
        lines.append(f"device list count equals the compliance counts' total: {_yes(same)}")
    try:
        stale = await tools.list_stale_devices(gc, limit=25, now=now)
    except Exception as e:  # noqa: BLE001
        return [*lines, f"list_stale_devices: {_error(e)}"]
    rows = [f for f in stale if is_row(f)]
    notes = [f for f in stale if not is_row(f)]
    if not rows:
        return [*lines, "list_stale_devices: no rows (a permission finding, or no stale device)"]
    cutoff = now - timedelta(days=tools.STALE_DAYS)
    gaps = [_ev(f, "gaps") for f in rows]
    counts = [0 if g == "none" else len(g.split(", ")) for g in gaps]
    lines += [
        f"stale rows carry a gaps line: {_yes(all(gaps))}",
        f"stale rows are worst first: {_yes(counts == sorted(counts, reverse=True))}",
        "every stale row is older than the cutoff: " + _yes(all(
            (tools._parse_dt(_ev(f, 'last_sync')) or now) < cutoff for f in rows)),
    ]
    if not notes:
        lines.append("stale note states a total: no note (every stale device is shown)")
    else:
        total = _ev(notes[0], "total")
        equal = "equal to" if total == _ev(summary, "devices_stale") else "NOT equal to"
        lines.append("stale note states a total: " + (
            f"yes, {equal} the summary's stale count" if total else "no"))
    return lines


def _show(label: str, findings) -> None:
    print(f"\n=== {label}: {len(findings)} finding(s) ===")
    for f in findings[:8]:
        print(json.dumps(redact_finding(f).model_dump(), indent=2, default=str))
    if len(findings) > 8:
        print(f"... ({len(findings) - 8} more)")


async def main() -> None:
    load_platform_env("intune")
    shape = "--shape" in sys.argv[1:]
    cfg = PlatformConfig.from_env("INTUNE")
    if shape:
        async with GraphClient(cfg) as gc:
            started = time.monotonic()
            lines = await shape_lines(gc)
            print("\n".join(lines))
            print(f"both reads took {time.monotonic() - started:.1f} s")
        return
    print(f"Tenant {cfg.tenant_id[:8]}…  client {cfg.client_id[:8]}…  (secrets not shown)")
    async with GraphClient(cfg) as gc:
        _show("get_compliance_summary", await tools.get_compliance_summary(gc))
        devices = await tools.list_managed_devices(gc, limit=5)
        _show("list_managed_devices", devices)
        _show(
            "list_managed_devices(noncompliant)",
            await tools.list_managed_devices(gc, "noncompliant", 5),
        )
        # get_managed_device by name (the cross-platform triage pivot): reuse a real
        # device name surfaced above so the smoke test is self-contained.
        if devices and devices[0].entity is not None:
            name = devices[0].entity.name or devices[0].entity.id
            _show(f"get_managed_device({name})", await tools.get_managed_device(gc, name))
        _show("list_stale_devices", await tools.list_stale_devices(gc, days=30, limit=5))
        _show("list_compliance_policies", await tools.list_compliance_policies(gc, limit=5))
        _show("list_configuration_profiles", await tools.list_configuration_profiles(gc, limit=5))


if __name__ == "__main__":
    asyncio.run(main())
