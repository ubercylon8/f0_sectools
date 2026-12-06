"""Live smoke test for the agents MCP server against a real tenant.

Usage:
    1. Copy servers/agents-mcp/.env.agents.example to ./.env.agents and fill in
       AGENTS_TENANT_ID / AGENTS_CLIENT_ID / AGENTS_CLIENT_SECRET.
    2. uv run python scripts/live_smoke_agents.py [--show-names]

Collects one snapshot, runs the four tools over it and prints COUNTS and finding
types per tool. Entity names (agent, owner and device names) are printed only
with --show-names. Secrets are never printed. A missing permission shows up as
a coverage note, not a crash.
"""
from __future__ import annotations

import argparse
import asyncio
from collections import Counter
from datetime import UTC, datetime

from f0_agents_mcp import tools
from f0_agents_mcp.inventory import Snapshot, collect_snapshot
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.schema.findings import Finding

load_platform_env("agents")


def format_findings(label: str, findings: list[Finding], show_names: bool = False) -> str:
    """Counts and finding types for one tool; entity names only when asked."""
    types = Counter(f.finding_type.value for f in findings)
    lines = [f"\n=== {label}: {len(findings)} finding(s) ===",
             "  types: " + (", ".join(f"{k}={v}" for k, v in sorted(types.items())) or "none")]
    if show_names:
        for f in findings:
            name = f.entity.name if f.entity and f.entity.name else ""
            if name:
                lines.append(f"  - {name}")
    return "\n".join(lines)


def format_snapshot(snap: Snapshot) -> str:
    kinds = Counter(r.kind for r in snap.records)
    lines = [f"Snapshot: {len(snap.records)} record(s), "
             f"{len(snap.coverage)} read(s) succeeded, {len(snap.notes)} note(s)",
             "  kinds: " + (", ".join(f"{k}={v}" for k, v in sorted(kinds.items())) or "none")]
    lines += [f"  note: {n}" for n in snap.notes]
    return "\n".join(lines)


async def main(show_names: bool) -> None:
    cfg = PlatformConfig.from_env("AGENTS")  # raises clearly if creds missing
    print(f"Tenant {cfg.tenant_id[:8]}…  client {cfg.client_id[:8]}…  (secrets not shown)")
    async with GraphClient(cfg) as gc:
        snap = await collect_snapshot(gc)
    print(format_snapshot(snap))
    now = datetime.now(UTC)
    for label, call in [
        ("get_agent_summary", lambda: tools.get_agent_summary(snap, now)),
        ("list_endpoint_agents", lambda: tools.list_endpoint_agents(snap, now, limit=25)),
        ("list_cloud_agents", lambda: tools.list_cloud_agents(snap, now, limit=25)),
    ]:
        try:
            print(format_findings(label, call(), show_names))
        except Exception as e:  # noqa: BLE001 — smoke test: report and continue
            print(f"\n=== {label}: ERROR ===\n{type(e).__name__}: {e}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--show-names", action="store_true",
                        help="also print agent, owner and device names (default: counts only)")
    args = parser.parse_args()
    asyncio.run(main(args.show_names))
