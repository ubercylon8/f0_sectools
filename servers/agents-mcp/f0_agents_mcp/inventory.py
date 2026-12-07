"""One snapshot of every agent the tenant shows: the reads, merged and joined."""
from __future__ import annotations

import asyncio
import hashlib
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from .collect import read_agent_table, read_entra, read_process_signals
from .records import AgentRecord, is_local_platform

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
    notes: tuple[str, ...]  # one note per read that failed: its label and cause only
    collected_at: str  # ISO, UTC
    # Why each read outside ``coverage`` was not read: "denied" (HTTP 403),
    # "error:<status or exception class>", or "not_attempted" (its base read
    # failed). Read-only; a plain dict passed in is copied and wrapped.
    causes: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        object.__setattr__(self, "causes", MappingProxyType(dict(self.causes)))

    def cause(self, read: str) -> str:
        """The cause for an unread input; "error:unknown" when none was recorded."""
        return self.causes.get(read, "error:unknown")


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

    A row with a device, or one whose ``Platform`` marks it as a local agent
    (its device name may be missing), is an endpoint agent. Any other row whose
    ``entra_agent_id`` is a collected cloud agent's id is merged into that agent.
    What is left is a cloud agent known to Defender only, with status "unknown".
    """
    cloud_by_id = {c.agent_id.lower(): i for i, c in enumerate(cloud) if c.agent_id}
    merged = list(cloud)
    kept: list[AgentRecord] = []
    defender_only: list[AgentRecord] = []
    for row in endpoint:
        at = cloud_by_id.get(row.entra_agent_id.lower()) if row.entra_agent_id else None
        if row.device or is_local_platform(row.platform):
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
            # Nothing about its directory status, roles or grants was looked up.
            # Whether an Entra identity exists depends on what was read, so the
            # tools add that note from the snapshot's coverage.
            defender_only.append(replace(
                row, kind="cloud_agent", device_type="Cloud", status="unknown"))
            continue
        target = _add_reach(merged[at], row.reach)
        if "also in Defender's agent table" not in target.notes:
            target = replace(target, notes="; ".join(
                n for n in (target.notes, "also in Defender's agent table") if n))
        merged[at] = target
    return kept + merged + defender_only


async def collect_snapshot(gc: Any, *, days: int = 7, now: datetime | None = None) -> Snapshot:
    """Collect every read once. ``now`` stamps the snapshot; when it is None the
    wall clock is read here (the server passes nothing, tests pass a fixed time)."""
    table, procs, cloud = await asyncio.gather(
        read_agent_table(gc), read_process_signals(gc, days), read_entra(gc))
    coverage = table.coverage | procs.coverage | cloud.coverage
    causes = {**cloud.causes, **table.causes, **procs.causes}
    for read in READS:  # every unread input carries a cause, even an unforeseen one
        if read not in coverage:
            causes.setdefault(read, "error:unknown")
    notes = cloud.notes + table.notes + procs.notes
    process = [replace(r, agent_id=process_id(r.product, r.device, r.owner))
               for r in procs.records]
    records = merge_agent_table(table.records, cloud.records) + process
    stamp = (now or datetime.now(UTC)).astimezone(UTC).isoformat()
    return Snapshot(tuple(records), frozenset(coverage), tuple(notes), stamp,
                    causes={r: c for r, c in causes.items() if r not in coverage})


class SnapshotCache:
    """One snapshot, kept for a while; the cache, not a caller, owns a collection.

    - A collection runs as a task the cache holds. Callers wait on it through
      ``asyncio.shield``: a caller that gives up (its own timeout, a
      cancellation) does not cancel the collection, and the next caller joins
      the one in flight instead of starting another.
    - A collection has a ceiling of ``timeout_seconds`` (300 by default). Past
      it the collection fails with ``TimeoutError`` and nothing is stored.
    - A collection that raises is not stored, so the next call collects again.
    - A snapshot in which some reads failed is a successful collection and is
      kept ``ttl_seconds`` (300). One in which NO read succeeded (empty
      coverage) is kept only ``empty_ttl_seconds`` (30), so one network blip
      does not cost five minutes of "not read".
    """

    def __init__(
        self,
        ttl_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        *,
        empty_ttl_seconds: float = 30.0,
        timeout_seconds: float = 300.0,
    ) -> None:
        self._ttl = ttl_seconds
        self._empty_ttl = empty_ttl_seconds
        self._timeout = timeout_seconds
        self._clock = clock
        self._snapshot: Snapshot | None = None
        self._stored_at = 0.0
        self._task: asyncio.Task[Snapshot] | None = None

    def _fresh(self) -> Snapshot | None:
        snap = self._snapshot
        if snap is None:
            return None
        ttl = self._ttl if snap.coverage else self._empty_ttl
        return snap if self._clock() - self._stored_at < ttl else None

    async def _run(self, collect: Callable[[], Awaitable[Snapshot]]) -> Snapshot:
        async with asyncio.timeout(self._timeout):
            snap = await collect()
        self._snapshot = snap
        self._stored_at = self._clock()
        return snap

    async def get(self, collect: Callable[[], Awaitable[Snapshot]]) -> Snapshot:
        snap = self._fresh()
        if snap is not None:
            return snap
        # No await between the check and the assignment: one task per collection.
        if self._task is None or self._task.done():
            self._task = asyncio.ensure_future(self._run(collect))
            # Retrieve a failure even when every caller has gone, so it is not
            # reported as "never retrieved"; a waiting caller still gets it.
            self._task.add_done_callback(_consume)
        return await asyncio.shield(self._task)


def _consume(task: asyncio.Task[Snapshot]) -> None:
    if not task.cancelled():
        task.exception()
