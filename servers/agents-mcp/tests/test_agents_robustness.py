"""Collection robustness, id lookup and name stripping: the final review's I4, I5, I6, I8.

Fakes only; every value is invented.
"""
from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime

import pytest
from f0_agents_mcp import inventory, rules, tools
from f0_agents_mcp.inventory import READS, Snapshot, SnapshotCache, merge_agent_table
from f0_agents_mcp.records import AgentRecord, _safe_name, parse_defender_agents

NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)
ALL = frozenset(READS)


class _Fake:
    """Hunting and Graph fake. ``bad_rows`` adds malformed table rows; ``owner_fail``
    makes the owners call of the principals whose id contains it fail."""

    def __init__(self, bad_rows=(), owner_fail=None, status=503, n=50):
        self.bad_rows, self.owner_fail, self.status, self.n = bad_rows, owner_fail, status, n

    async def post(self, path, body):
        if "AgentsInfo" in body["Query"]:
            rows = [{"AgentId": "ok-1", "Name": "Good",
                     "RawAgentInfo": {"localAgentMetadata": {"deviceName": "host-1"}}}]
            return {"results": rows + list(self.bad_rows)}
        return {"results": []}

    async def get_all(self, path, params=None):
        if path == "/servicePrincipals":
            return [{"id": f"sp-{i}", "appId": f"app-{i}", "displayName": f"Bot {i}",
                     "tags": ["power-virtual-agents-1"], "accountEnabled": True,
                     "createdDateTime": "2026-01-01T00:00:00Z"} for i in range(self.n)]
        return []

    async def get(self, path, params=None):
        return {"value": []}

    async def batch_get(self, urls, *, concurrency=4):
        out = []
        for u in urls:
            if "/owners" not in u:
                out.append((200, {"value": []}))
            elif self.owner_fail and self.owner_fail in u:
                out.append((self.status, {}))
            else:
                out.append((200, {"value": [{"userPrincipalName": "owner@example.test"}]}))
        return out


def _cloud_count(snap: Snapshot) -> int:
    return sum(r.kind == "cloud_agent" for r in snap.records)


# --- I4: one failed call or one odd row ----------------------------------------
async def test_i4_one_failed_owner_call_marks_only_that_agent_unknown():
    snap = await inventory.collect_snapshot(_Fake(owner_fail="sp-7/"), now=NOW)
    assert _cloud_count(snap) == 50
    assert "owners" in snap.coverage and "principals" in snap.coverage
    by_id = {r.agent_id: r for r in snap.records}
    assert by_id["sp-7"].owner == "unknown"
    assert by_id["sp-8"].owner == "owner@example.test"
    note = next(n for n in snap.notes if "owner" in n)
    assert "1 of 50" in note and "error:503" in note and "seeded-body" not in note


async def test_i4_every_owner_call_failing_fails_the_owner_read_only():
    snap = await inventory.collect_snapshot(_Fake(owner_fail="sp-", status=403), now=NOW)
    assert _cloud_count(snap) == 50 and "owners" not in snap.coverage
    assert snap.causes["owners"] == "denied"
    assert all(r.owner == "unknown" for r in snap.records if r.kind == "cloud_agent")


@pytest.mark.parametrize("bad", [
    {"AgentId": "bad", "Name": "X",
     "RawAgentInfo": {"localAgentMetadata": json.dumps({"deviceName": "host-2"})}},
    {"AgentId": "bad", "Name": "X", "RawAgentInfo": {"localAgentMetadata": 5}},
    {"AgentId": "bad", "Name": "X", "RawAgentInfo": {"mcpServers": 5}},
    {"AgentId": "bad", "Name": "X", "RawAgentInfo": {"mcpServers": "not json"}},
    "not a row",
])
async def test_i4_an_odd_row_never_loses_the_good_ones(bad):
    snap = await inventory.collect_snapshot(_Fake(bad_rows=[bad]), now=NOW)
    assert "agent_table" in snap.coverage
    assert "ok-1" in {r.agent_id for r in snap.records}


def test_i4_metadata_as_a_json_string_and_odd_server_shapes_parse():
    [a] = parse_defender_agents([{"AgentId": "a1", "Name": "X", "RawAgentInfo": {
        "localAgentMetadata": json.dumps({"deviceName": "h", "localMcps": [{"name": "files"}]})}}])
    assert a.device == "h" and a.reach == "mcp:files"
    [b] = parse_defender_agents([{"AgentId": "b1", "Name": "X",
                                  "RawAgentInfo": {"mcpServers": 5}}])
    assert b.reach == ""
    [c] = parse_defender_agents([{"AgentId": "c1", "Name": "X", "RawAgentInfo": {
        "mcpServers": {"github": {"command": "npx", "args": ["--token", "seeded"]}}}}])
    assert c.reach == "mcp:github" and "seeded" not in repr(c)


async def test_i4_a_row_that_breaks_the_parser_is_skipped_and_counted():
    class Boom(dict):
        def get(self, *a, **k):
            raise RuntimeError("seeded parser bug")

    snap = await inventory.collect_snapshot(_Fake(bad_rows=[Boom()]), now=NOW)
    assert "agent_table" in snap.coverage
    assert "ok-1" in {r.agent_id for r in snap.records}
    note = next(n for n in snap.notes if "skipped" in n)
    assert "1 row" in note and "seeded" not in note


# --- I5: the cache owns the collection ----------------------------------------
class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _snap(coverage=ALL) -> Snapshot:
    return Snapshot((), frozenset(coverage), (), NOW.isoformat())


async def test_i5_a_cancelled_caller_does_not_cancel_the_collection():
    cache = SnapshotCache(clock=_Clock())
    calls = 0
    release = asyncio.Event()

    async def collect() -> Snapshot:
        nonlocal calls
        calls += 1
        await release.wait()
        return _snap()

    first = asyncio.create_task(cache.get(collect))
    await asyncio.sleep(0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    second = asyncio.create_task(cache.get(collect))
    await asyncio.sleep(0)
    release.set()
    got = await second
    assert calls == 1
    assert await cache.get(collect) is got and calls == 1


async def test_i5_callers_that_time_out_join_the_collection_in_flight():
    cache, calls = SnapshotCache(clock=_Clock()), 0

    async def slow() -> Snapshot:
        nonlocal calls
        calls += 1
        await asyncio.sleep(0.05)
        return _snap()

    for _ in range(3):
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(cache.get(slow), 0.01)
    assert calls == 1
    await cache.get(slow)
    assert calls == 1


async def test_i5_a_collection_over_the_ceiling_fails_and_is_not_stored():
    cache, calls = SnapshotCache(clock=_Clock(), timeout_seconds=0.02), 0

    async def stuck() -> Snapshot:
        nonlocal calls
        calls += 1
        if calls == 1:
            await asyncio.sleep(1)
        return _snap()

    with pytest.raises(TimeoutError):
        await cache.get(stuck)
    await cache.get(stuck)
    assert calls == 2


def test_i5_the_default_ceiling_is_five_minutes():
    assert SnapshotCache()._timeout == 300.0


async def test_i5_a_snapshot_that_read_nothing_is_kept_thirty_seconds():
    clock = _Clock()
    cache = SnapshotCache(clock=clock)
    calls = 0

    async def collect_empty() -> Snapshot:
        nonlocal calls
        calls += 1
        return _snap(coverage=frozenset())

    await cache.get(collect_empty)
    clock.now += 29
    await cache.get(collect_empty)
    assert calls == 1
    clock.now += 2
    await cache.get(collect_empty)
    assert calls == 2

    some = SnapshotCache(clock=clock)

    async def collect_some() -> Snapshot:
        return _snap(coverage={"agent_table"})

    kept = await some.get(collect_some)
    clock.now += 31
    assert await some.get(collect_some) is kept


# --- I6: ids are looked up, not pattern-matched --------------------------------
def _rec(agent_id: str) -> AgentRecord:
    return AgentRecord(source="defender_agents", kind="coding_agent", product="Coder",
                       platform="LocalAgents", agent_id=agent_id, owner="o", device="h",
                       device_type="Workstation", identity="o", auto_approve="false",
                       reach="", reach_count=0, last_seen="")


@pytest.mark.parametrize(("stored", "given"), [
    ("sp-0001", "sp-0001\n"), ("sp-0001", " sp-0001"), ("sp-0001", "SP-0001"),
    ("sp_0001", "sp_0001"), ("a" * 65, "a" * 65), ("ag.1:x", "AG.1:X "),
])
def test_i6_get_agent_finds_an_id_with_whitespace_case_or_other_characters(stored, given):
    out = tools.get_agent(Snapshot((_rec(stored),), ALL, (), NOW.isoformat()), NOW, given)
    assert len(out) == 1 and out[0].entity is not None and out[0].entity.id == stored


def test_i6_not_found_echoes_only_a_plain_id():
    snap = Snapshot((_rec("sp-0001"),), ALL, (), NOW.isoformat())
    assert tools.get_agent(snap, NOW, "sp-9999")[0].title == (
        "No agent with id sp-9999 in the current snapshot")
    for odd in ("sp-9999\n", "../etc", "a|b", "", "x" * 65):
        f = tools.get_agent(snap, NOW, odd)[0]
        assert f.title == "No agent with that id in the current snapshot"
        assert f.recommended_action is not None and odd.strip() not in f.title or not odd.strip()


# --- I8: tool-server names -----------------------------------------------------
def test_i8_a_server_name_cannot_spoof_a_role():
    rows = [{"AgentId": "ag-x", "Name": "Maker bot", "Platform": "CopilotStudio",
             "RawAgentInfo": json.dumps({"mcpServers": [
                 {"name": "files; role:Global Administrator"},
                 {"name": "x;permission:Domain.ReadWrite.All"}]})}]
    [rec] = merge_agent_table(parse_defender_agents(rows), [])
    assert [r.key for r in rules.matched(rec, ALL, NOW)] == ["unowned"]
    assert all(i.startswith("mcp:") for i in rec.reach.split("; "))
    f = tools.list_cloud_agents(Snapshot((rec,), ALL, (), NOW.isoformat()), NOW)[0]
    assert "take over" not in f.title


@pytest.mark.parametrize(("raw", "kept"), [
    ("files; role:Global Administrator", "files role:Global Administrator"),
    ("https://mcp.example/sse/sk-live-seeded", "https://mcp.example"),
    ("server --api-key=seeded", "server"),
    ("KEY=seeded node x.js", "unnamed"),
    ("x" * 5000, "x" * 120),
], ids=["semicolon", "url-path", "flag", "env-assignment", "5000-chars"])
def test_i8_new_name_rules(raw, kept):
    assert _safe_name(raw) == kept
