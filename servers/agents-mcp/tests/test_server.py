"""Offline tests for the snapshot cache and the server's registration."""
from __future__ import annotations

import asyncio
import typing
from datetime import UTC, datetime

import pytest
from f0_agents_mcp import server, tools
from f0_agents_mcp.inventory import Snapshot, SnapshotCache

TOOL_NAMES = {"get_agent_summary", "list_endpoint_agents", "list_cloud_agents", "get_agent"}


def _snap(tag: str = "a") -> Snapshot:
    # One read succeeded: a snapshot that read nothing is kept only 30 seconds (I5).
    return Snapshot((), frozenset({"agent_table"}), (tag,),
                    datetime(2026, 12, 6, tzinfo=UTC).isoformat())


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


async def test_cache_collects_once_within_the_ttl_and_again_after_it():
    clock = _Clock()
    cache = SnapshotCache(ttl_seconds=300.0, clock=clock)
    calls = 0

    async def collect() -> Snapshot:
        nonlocal calls
        calls += 1
        return _snap(str(calls))

    first = await cache.get(collect)
    clock.now += 299
    assert await cache.get(collect) is first
    assert calls == 1
    clock.now += 2
    second = await cache.get(collect)
    assert calls == 2
    assert second is not first


async def test_cache_shares_one_collection_between_concurrent_callers():
    cache = SnapshotCache(clock=_Clock())
    calls = 0
    release = asyncio.Event()

    async def collect() -> Snapshot:
        nonlocal calls
        calls += 1
        await release.wait()
        return _snap()

    tasks = [asyncio.create_task(cache.get(collect)) for _ in range(4)]
    await asyncio.sleep(0)
    await asyncio.sleep(0)
    release.set()
    results = await asyncio.gather(*tasks)
    assert calls == 1
    assert all(r is results[0] for r in results)


async def test_cache_does_not_keep_a_collection_that_raised():
    cache = SnapshotCache(clock=_Clock())
    calls = 0

    async def collect() -> Snapshot:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("boom")
        return _snap()

    with pytest.raises(RuntimeError):
        await cache.get(collect)
    snap = await cache.get(collect)
    assert calls == 2
    assert await cache.get(collect) is snap
    assert calls == 2


async def test_cache_keeps_a_snapshot_with_failed_reads():
    cache = SnapshotCache(clock=_Clock())
    calls = 0

    async def collect() -> Snapshot:
        nonlocal calls
        calls += 1
        return Snapshot((), frozenset(), ("sponsors: not permitted",), "2026-12-06T00:00:00+00:00")

    await cache.get(collect)
    await cache.get(collect)
    assert calls == 1


async def test_server_registers_exactly_four_tools_with_closed_enums():
    listed = {t.name: t for t in await server.mcp.list_tools()}
    assert set(listed) == TOOL_NAMES
    ep = listed["list_endpoint_agents"].input_schema["properties"]
    cl = listed["list_cloud_agents"].input_schema["properties"]
    assert tuple(ep["kind"]["enum"]) == tools.ENDPOINT_KINDS
    assert tuple(ep["risk"]["enum"]) == tools.ENDPOINT_RISKS
    assert tuple(cl["risk"]["enum"]) == tools.CLOUD_RISKS
    assert set(listed["get_agent"].input_schema["properties"]) == {"agent_id"}
    assert listed["get_agent_summary"].input_schema.get("properties", {}) == {}


def test_server_literals_match_the_tool_tuples():
    def values(fn, param):
        return typing.get_args(typing.get_type_hints(fn)[param])

    assert values(server.list_endpoint_agents, "kind") == tools.ENDPOINT_KINDS
    assert values(server.list_endpoint_agents, "risk") == tools.ENDPOINT_RISKS
    assert values(server.list_cloud_agents, "risk") == tools.CLOUD_RISKS


def test_docstrings_route_on_the_right_cues():
    summary = server.get_agent_summary.__doc__.lower()
    assert "count" in summary and "first" not in summary
    assert "does not list" in summary
    assert "not a hunt" in server.list_endpoint_agents.__doc__.lower()
    doc = server.list_cloud_agents.__doc__.lower()
    assert "ai agents" in doc and "not every service principal" in doc
    assert "copied from a list" in server.get_agent.__doc__.lower()


async def test_a_tool_returns_rendered_findings_from_the_cache(monkeypatch):
    snap = Snapshot((), frozenset(), (), datetime(2026, 12, 6, tzinfo=UTC).isoformat())

    async def fake_snapshot():
        return snap

    monkeypatch.setattr(server, "_snapshot", fake_snapshot)
    out = await server.get_agent_summary()
    assert out and all(f["source"] == "agents" for f in out)
