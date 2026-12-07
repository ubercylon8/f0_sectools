"""Live smoke test for the agents MCP server against a real tenant.

Usage:
    1. Copy servers/agents-mcp/.env.agents.example to ./.env.agents and fill in
       AGENTS_TENANT_ID / AGENTS_CLIENT_ID / AGENTS_CLIENT_SECRET.
    2. uv run python scripts/live_smoke_agents.py [--show-names]

Collects one snapshot, runs the four tools over it and prints COUNTS, finding
types and the SHAPES the package assumes (one run settles them): collection time,
which reads succeeded and why each other one did not, records by source and kind,
device types, the agent table's name and Entra-id columns, the id characters the
get_agent echo rule meets, the mcpServers shapes, the sign-in split, appIds on
agent identities, and the number of Graph and hunting calls.

By default only counts, causes and product vocabulary are printed: never an
agent, owner or device name, an id, a URL, a note or an exception's text. Those
appear only with --show-names. Secrets are never printed.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from f0_agents_mcp import tools
from f0_agents_mcp.collect import AGENT_IDENTITY_PATH, _people
from f0_agents_mcp.inventory import READS, Snapshot, collect_snapshot
from f0_agents_mcp.records import _as_obj, is_deleted_row, parse_defender_rows
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.schema.findings import Finding

load_platform_env("agents")

HUNTING_PATH = "/security/runHuntingQuery"


@dataclass
class Shapes:
    """What one collection saw on the wire, kept only by this script.

    ``agent_rows`` are the raw ``AgentsInfo`` rows, ``identities`` the raw
    agent-identity list, and ``owner_results`` / ``sponsor_results`` the raw
    (status, body) of each owners / sponsors batch item; the package never keeps
    raw rows (the Snapshot holds records only), so the script captures them in its own
    client wrapper.
    """

    agent_rows: list[Any] = field(default_factory=list)
    identities: list[Any] = field(default_factory=list)
    owner_results: list[tuple[int, dict[str, Any]]] = field(default_factory=list)
    sponsor_results: list[tuple[int, dict[str, Any]]] = field(default_factory=list)
    graph_calls: int = 0
    hunting_calls: int = 0
    seconds: float = 0.0


class _Recording:
    """Wraps a GraphClient: keeps the two raw reads above, passes everything on."""

    def __init__(self, gc: Any, shapes: Shapes) -> None:
        self._gc, self._shapes = gc, shapes

    async def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        resp: dict[str, Any] = await self._gc.post(path, body)
        if "AgentsInfo" in str(body.get("Query", "")):
            self._shapes.agent_rows = list(resp.get("results") or [])
        return resp

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        result: dict[str, Any] = await self._gc.get(path, params=params)
        return result

    async def batch_get(
        self, urls: list[str], *, concurrency: int = 4
    ) -> list[tuple[int, dict[str, Any]]]:
        results: list[tuple[int, dict[str, Any]]] = await self._gc.batch_get(
            urls, concurrency=concurrency)
        if urls and "/owners?" in urls[0]:
            self._shapes.owner_results = list(results)
        elif urls and "/sponsors?" in urls[0]:
            self._shapes.sponsor_results = list(results)
        return results

    async def get_all(self, path: str, params: dict[str, Any] | None = None) -> list[Any]:
        items: list[Any] = await self._gc.get_all(path, params=params)
        if path == AGENT_IDENTITY_PATH:
            self._shapes.identities = list(items)
        return items


def _count_requests(gc: Any, shapes: Shapes) -> None:
    """Count every HTTP request the client makes (pages included), by kind."""
    request = gc._request

    async def counted(method: str, path: str, **kw: Any) -> Any:
        if path.endswith(HUNTING_PATH):
            shapes.hunting_calls += 1
        else:
            shapes.graph_calls += 1
        return await request(method, path, **kw)

    gc._request = counted


def _counts(counter: Counter[str]) -> str:
    return ", ".join(f"{k}={v}" for k, v in sorted(counter.items())) or "none"


_CLASSES = (("letters", r"[A-Za-z]"), ("digits", r"[0-9]"), ("hyphen", r"-"),
            ("underscore", r"_"), ("dot", r"\."), ("colon", r":"))


def id_classes(ids: list[str]) -> str:
    """Which character classes the ids use, and the longest id's length (no id printed)."""
    seen: set[str] = set()
    for i in ids:
        for name, pattern in _CLASSES:
            if re.search(pattern, i):
                seen.add(name)
        if re.search(r"[^A-Za-z0-9\-_.:]", i):
            seen.add("other")
    order = [name for name, _ in _CLASSES] + ["other"]
    longest = max((len(i) for i in ids), default=0)
    return f"{', '.join(c for c in order if c in seen) or 'none'}; max length {longest}"


def _shape_of(value: Any) -> str:
    if value is None:
        return "absent"
    value = _as_obj(value)
    for name, kind in (("list", list), ("dict", dict), ("str", str)):
        if isinstance(value, kind):
            return name
    return type(value).__name__


def _has_people(item: tuple[int, dict[str, Any]]) -> bool:
    status, body = item
    return status == 200 and bool(_people(body))


def _nameless(item: tuple[int, dict[str, Any]]) -> int:
    """Objects in one answer that carry an id but neither name field."""
    status, body = item
    if status != 200:
        return 0
    return sum(1 for o in body.get("value") or []
               if isinstance(o, dict) and not (o.get("userPrincipalName") or o.get("displayName"))
               and o.get("id"))


def format_shapes(snap: Snapshot, shapes: Shapes) -> str:
    """Counts and product vocabulary only: every line is safe to paste anywhere."""
    recs = snap.records
    entra = [r for r in recs if r.source == "entra"]
    object_ids = {r.agent_id.lower() for r in entra if r.agent_id}
    app_ids = {r.identity.lower() for r in entra if r.identity}
    rows = [r for r in shapes.agent_rows if isinstance(r, dict)]
    with_entra = [str(r.get("EntraAgentId")).lower() for r in rows if r.get("EntraAgentId")]
    raw_info = [_as_obj(r.get("RawAgentInfo")) for r in rows]
    mcp_shapes = Counter(
        _shape_of(i.get("mcpServers")) if isinstance(i, dict) else "no RawAgentInfo"
        for i in raw_info)
    unreadable = parse_defender_rows(shapes.agent_rows)[1] - (len(shapes.agent_rows) - len(rows))
    ids = [r.agent_id for r in recs]
    sign_in = Counter("not read" if not r.last_sign_in else
                      "never" if r.last_sign_in == "never" else "dated" for r in entra)
    lines = [
        f"Collection: {shapes.seconds:.1f} s; {shapes.graph_calls} Graph call(s), "
        f"{shapes.hunting_calls} hunting call(s)",
        "  read: " + (", ".join(r for r in READS if r in snap.coverage) or "nothing"),
        "  not read: " + (", ".join(f"{r} ({snap.cause(r)})" for r in READS
                                    if r not in snap.coverage) or "none"),
        f"Records: {len(recs)}",
        "  by source: " + _counts(Counter(r.source for r in recs)),
        "  by kind: " + _counts(Counter(r.kind for r in recs)),
        "  device types: " + _counts(Counter(r.device_type or "(empty)" for r in recs
                                             if r.source != "entra")),
        f"Agent table rows: {len(shapes.agent_rows)} ({len(shapes.agent_rows) - len(rows)} "
        "not an object)",
        f"  left out as deleted: {sum(1 for r in rows if is_deleted_row(r))}; "
        f"unreadable: {unreadable}",
        f"  with Name: {sum(1 for r in rows if r.get('Name'))}, "
        f"with AgentName: {sum(1 for r in rows if r.get('AgentName'))}",
        f"  with EntraAgentId: {len(with_entra)}; equal to a collected object id: "
        f"{sum(1 for e in with_entra if e in object_ids)}, to a collected appId: "
        f"{sum(1 for e in with_entra if e in app_ids)}",
        "  mcpServers shape: " + _counts(mcp_shapes),
        f"Agent ids: {len(ids)}; the get_agent echo rule accepts "
        f"{sum(1 for i in ids if tools._ID.fullmatch(i))}",
        "  characters: " + id_classes(ids),
        "Entra last_sign_in: " + _counts(sign_in),
        f"Agent identities listed: {len(shapes.identities)}; carrying an appId: "
        f"{sum(1 for i in shapes.identities if isinstance(i, dict) and i.get('appId'))}",
        f"Owners: {sum(1 for i in shapes.owner_results if _has_people(i))} of "
        f"{len(shapes.owner_results)} agent(s) have at least one; "
        f"{sum(_nameless(i) for i in shapes.owner_results)} owner object(s) with no readable name",
        f"Sponsors: {sum(1 for i in shapes.sponsor_results if _has_people(i))} of "
        f"{len(shapes.sponsor_results)} agent identit(ies) have at least one",
    ]
    return "\n".join(lines)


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


def format_snapshot(snap: Snapshot, show_names: bool = False) -> str:
    """Record and read counts; the notes (which can name what failed) only when asked."""
    kinds = Counter(r.kind for r in snap.records)
    lines = [f"Snapshot: {len(snap.records)} record(s), "
             f"{len(snap.coverage)} read(s) succeeded, {len(snap.notes)} note(s)",
             "  kinds: " + (", ".join(f"{k}={v}" for k, v in sorted(kinds.items())) or "none")]
    if show_names:
        lines += [f"  note: {n}" for n in snap.notes]
    return "\n".join(lines)


def format_error(label: str, exc: BaseException, show_names: bool = False) -> str:
    """A tool that raised: its exception class only, the text only when asked."""
    detail = f"{type(exc).__name__}: {exc}" if show_names else type(exc).__name__
    return f"\n=== {label}: ERROR ===\n{detail}"


async def main(show_names: bool) -> None:
    cfg = PlatformConfig.from_env("AGENTS")  # raises clearly if creds missing
    print(f"Tenant {cfg.tenant_id[:8]}…  client {cfg.client_id[:8]}…  (secrets not shown)")
    shapes = Shapes()
    async with GraphClient(cfg) as gc:
        _count_requests(gc, shapes)
        started = time.monotonic()
        snap = await collect_snapshot(_Recording(gc, shapes))
        shapes.seconds = time.monotonic() - started
    print(format_snapshot(snap, show_names))
    print(format_shapes(snap, shapes))
    now = datetime.now(UTC)
    first_id = next((r.agent_id for r in snap.records), "")
    for label, call in [
        ("get_agent_summary", lambda: tools.get_agent_summary(snap, now)),
        ("list_endpoint_agents", lambda: tools.list_endpoint_agents(snap, now, limit=25)),
        ("list_cloud_agents", lambda: tools.list_cloud_agents(snap, now, limit=25)),
        ("get_agent (first record)", lambda: tools.get_agent(snap, now, first_id)),
    ]:
        try:
            print(format_findings(label, call(), show_names))
        except Exception as e:  # noqa: BLE001 — smoke test: report and continue
            print(format_error(label, e, show_names))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--show-names", action="store_true",
                        help="also print names, notes and error text (default: counts only)")
    args = parser.parse_args()
    asyncio.run(main(args.show_names))
