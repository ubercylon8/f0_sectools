"""One snapshot of every agent the tenant shows: the reads, merged and joined."""
from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from .collect import (
    collect_defender_agents,
    collect_entra_reads,
    collect_process_signals,
)
from .records import AgentRecord

READS = ("agent_table", "process_signals", "principals", "agent_identities", "roles",
         "app_permissions", "owners", "sponsors", "grants", "agent_users", "sign_ins")

# Application permission each read needs. "agent_users" is a guess: the design
# leaves it "to verify" and names none, so the live test confirms it.
READ_PERMISSION: dict[str, str] = {
    "agent_table": "ThreatHunting.Read.All",
    "process_signals": "ThreatHunting.Read.All",
    "principals": "Application.Read.All",
    "agent_identities": "AgentIdentity.Read.All",
    "roles": "RoleManagement.Read.Directory",
    "app_permissions": "Application.Read.All",
    "owners": "Application.Read.All",
    "sponsors": "AgentIdentity.ReadWrite.All",
    "grants": "DelegatedPermissionGrant.Read.All",
    "agent_users": "User.Read.All",
    "sign_ins": "AuditLog.Read.All",
}


@dataclass(frozen=True)
class Snapshot:
    records: tuple[AgentRecord, ...]
    coverage: frozenset[str]  # the READS that succeeded
    notes: tuple[str, ...]  # one redacted note per read that failed
    collected_at: str  # ISO, UTC


def process_id(tool: str, device: str, account: str) -> str:
    """A stable id for a process signal that holds no account or device name."""
    digest = hashlib.sha256(f"{tool}|{device}|{account}".encode()).hexdigest()
    return f"proc-{digest[:8]}"


def _join_notes(*notes: str) -> str:
    return "; ".join(n for n in notes if n)


def _add_reach(cloud: AgentRecord, items: str) -> AgentRecord:
    have = [i for i in cloud.reach.split("; ") if i]
    for item in (i for i in items.split("; ") if i):
        if item not in have:
            have.append(item)
    return replace(cloud, reach="; ".join(have), reach_count=len(have))


def merge_agent_table(endpoint: list[AgentRecord], cloud: list[AgentRecord]) -> list[AgentRecord]:
    """Fold the agent table's rows into one record per agent.

    A row with a device is an endpoint agent. A row without one whose
    ``entra_agent_id`` is a collected cloud agent's id is merged into that agent.
    Any other row is a cloud agent known to Defender only.
    """
    cloud_by_id = {c.agent_id.lower(): i for i, c in enumerate(cloud) if c.agent_id}
    merged = list(cloud)
    kept: list[AgentRecord] = []
    defender_only: list[AgentRecord] = []
    for row in endpoint:
        at = cloud_by_id.get(row.entra_agent_id.lower()) if row.entra_agent_id else None
        if row.device:
            # Stays an endpoint record (the endpoint rules need its device and
            # auto-approve flag); the notes say the two records are one agent.
            if at is not None:
                cloud_id = merged[at].agent_id
                merged[at] = replace(merged[at], notes=_join_notes(
                    merged[at].notes,
                    f"also on a device in Defender's agent table ({row.agent_id})"))
                row = replace(row, notes=_join_notes(row.notes, f"has Entra identity {cloud_id}"))
            kept.append(row)
            continue
        if at is None:
            note = "no Entra identity found"
            defender_only.append(replace(
                row, kind="cloud_agent", device_type="Cloud",
                notes="; ".join(n for n in (row.notes, note) if n)))
            continue
        target = _add_reach(merged[at], row.reach)
        if "also in Defender's agent table" not in target.notes:
            target = replace(target, notes="; ".join(
                n for n in (target.notes, "also in Defender's agent table") if n))
        merged[at] = target
    return kept + merged + defender_only


async def collect_snapshot(gc: Any, *, days: int = 7, now: datetime | None = None) -> Snapshot:
    (table, table_note), (procs, procs_note), (cloud, cloud_notes, cloud_cov) = (
        await asyncio.gather(
            collect_defender_agents(gc),
            collect_process_signals(gc, days),
            collect_entra_reads(gc)))
    coverage = set(cloud_cov)
    notes = list(cloud_notes)
    for name, note in (("agent_table", table_note), ("process_signals", procs_note)):
        if note:
            notes.append(note)
        else:
            coverage.add(name)
    process = [replace(r, agent_id=process_id(r.product, r.device, r.owner)) for r in procs]
    records = merge_agent_table(table, cloud) + process
    stamp = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
    return Snapshot(tuple(records), frozenset(coverage), tuple(notes), stamp)


class SnapshotCache:
    """Keep one snapshot for `ttl_seconds`; concurrent callers share one collection.

    A collection that raises is not stored, so the next call collects again. A
    snapshot in which some reads failed is a successful collection and is stored.
    """

    def __init__(
        self, ttl_seconds: float = 300.0, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = asyncio.Lock()
        self._snapshot: Snapshot | None = None
        self._stored_at = 0.0

    def _fresh(self) -> Snapshot | None:
        if self._snapshot is not None and self._clock() - self._stored_at < self._ttl:
            return self._snapshot
        return None

    async def get(self, collect: Callable[[], Awaitable[Snapshot]]) -> Snapshot:
        snap = self._fresh()
        if snap is not None:
            return snap
        async with self._lock:
            snap = self._fresh()  # another caller may have collected while we waited
            if snap is not None:
                return snap
            snap = await collect()
            self._snapshot = snap
            self._stored_at = self._clock()
            return snap
