"""Agent inventory: one local register of every AI agent the tenant can see.

Usage:
    uv run python scripts/agent_inventory.py [--out reports/agent-inventory] [--days 7]

Read-only. Three sources, each of which degrades to a note if it is unavailable:

  * defender_agents   Defender advanced hunting ``AgentsInfo`` — agents discovered
                      on endpoints (coding agents, chat apps, model runners), with
                      their configured tool (MCP) servers and auto-approve setting.
  * entra             Entra Agent ID agent identities (needs
                      ``AgentIdentity.Read.All``) merged with service principals
                      that carry the older agent tags, with owners, sponsors,
                      directory roles, Graph application permissions, delegated
                      grants and any attached agent user account.
  * endpoint_process  Deployed automation the agent table does not model
                      (n8n, agent frameworks, standalone MCP servers).

Privacy contract: names (people, devices, agents) are written ONLY to the local
register files, created owner-readable (0600). Standard output carries counts and
product names only, so the summary is safe to paste into a model conversation.
MCP command arguments are never stored: they routinely carry API keys.
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
from collections import Counter
from dataclasses import asdict, fields
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from f0_agents_mcp.collect import (  # noqa: F401 — re-exported for tests and callers
    AGENT_IDENTITY_PATH,
    AGENT_USER_PATH,
    GRAPH_APP_ID,
    collect_defender_agents,
    collect_entra_agents,
    collect_process_signals,
)
from f0_agents_mcp.records import (  # noqa: F401 — re-exported for tests and callers
    MICROSOFT_TENANT_IDS,
    AgentRecord,
    accountable_party,
    blueprint_label,
    classify_product,
    is_agent_tagged,
    parse_defender_agents,
    parse_entra_agents,
    parse_process_signals,
)
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.redaction.redact import redact_text


def summarize(records: list[AgentRecord]) -> dict[str, Any]:
    """Counts and product names only — never an owner, device or agent name."""
    local = [r for r in records if r.source != "entra"]
    cloud = [r for r in records if r.source == "entra"]
    return {
        "total": len(records),
        "by_source": dict(Counter(r.source for r in records)),
        "by_kind": dict(Counter(r.kind for r in records)),
        "local_products": dict(Counter(r.product for r in local).most_common(25)),
        "cloud_platforms": dict(Counter(r.platform for r in cloud)),
        "auto_approve_true": sum(r.auto_approve == "true" for r in records),
        "with_tool_servers": sum(1 for r in local if r.reach_count),
        "on_servers": sum(r.device_type == "Server" for r in records),
        "cloud_unowned": sum(r.owner == "unowned" for r in cloud),
        "cloud_sponsor_only": sum(
            r.owner != "unowned" and all(p.startswith("sponsor:") for p in r.owner.split("; "))
            for r in cloud),
        "cloud_disabled": sum(r.status == "disabled" for r in cloud),
        "cloud_with_roles_or_permissions": sum(r.reach_count > 0 for r in cloud),
        # Role, permission and scope names are product vocabulary, not tenant names.
        "cloud_reach": dict(Counter(
            item for r in cloud for item in r.reach.split("; ") if item).most_common(25)),
        "distinct_owners": len({r.owner for r in local if r.owner != "unknown"}),
        "distinct_devices": len({r.device for r in local if r.device}),
    }


_FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value: Any) -> Any:
    """Stop a spreadsheet from running a cell as a formula (CWE-1236).

    Agent, device and account names are set by tenant users, and the CSV register
    is meant to be opened by an analyst. A leading apostrophe makes the cell text.
    """
    if isinstance(value, str) and value.startswith(_FORMULA_LEADS):
        return "'" + value
    return value


def write_register(records: list[AgentRecord], out_dir: Path, date: str) -> tuple[Path, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    rows = [{k: redact_text(str(v)) if isinstance(v, str) else v for k, v in asdict(r).items()}
            for r in records]
    csv_path = out_dir / f"agent-inventory-{date}.csv"
    json_path = out_dir / f"agent-inventory-{date}.json"
    for path in (csv_path, json_path):
        # Create owner-only BEFORE writing: the register names people and devices.
        os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600))
        os.chmod(path, 0o600)
    with csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=[f.name for f in fields(AgentRecord)])
        writer.writeheader()
        writer.writerows({k: _csv_cell(v) for k, v in row.items()} for row in rows)
    json_path.write_text(json.dumps(rows, indent=1), encoding="utf-8")
    return csv_path, json_path



async def gather(days: int) -> tuple[list[AgentRecord], list[str]]:
    records: list[AgentRecord] = []
    notes: list[str] = []
    load_platform_env("defender")
    async with GraphClient(PlatformConfig.from_env("DEFENDER")) as gc:
        results = (await collect_defender_agents(gc), await collect_process_signals(gc, days))
        for recs, note in results:
            records += recs
            notes += [note] if note else []
    load_platform_env("entra")
    async with GraphClient(PlatformConfig.from_env("ENTRA")) as gc:
        recs, note, _coverage = await collect_entra_agents(gc)
        records += recs
        notes += [note] if note else []
    return records, notes


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--out", default="reports/agent-inventory",
                    help="directory for the register files")
    ap.add_argument("--days", type=int, default=7, help="look-back window for process signals")
    args = ap.parse_args()
    records, notes = asyncio.run(gather(args.days))
    date = datetime.now(UTC).strftime("%Y-%m-%d")
    csv_path, json_path = write_register(records, Path(args.out), date)
    print(json.dumps(summarize(records), indent=1))
    for n in notes:
        print(f"NOTE: {n}")
    print(f"Register (names inside, owner-readable only): {csv_path} and {json_path}")


if __name__ == "__main__":
    main()
