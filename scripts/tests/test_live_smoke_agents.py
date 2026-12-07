"""Offline test of the agents smoke script's formatting (the script is never run in CI)."""
from __future__ import annotations

import json

from f0_agents_mcp.inventory import READS, Snapshot
from f0_agents_mcp.records import AgentRecord
from f0_sectools_core.schema.findings import Entity, EntityKind, Finding, FindingType, Severity

from scripts.live_smoke_agents import (
    Shapes,
    _Recording,
    format_error,
    format_findings,
    format_shapes,
    format_snapshot,
    id_classes,
)

# Invented values that must never appear without --show-names.
SECRETS = ("Invented Bot", "owner@example.test", "host-seeded", "sp-seeded-0001",
           "https://seeded.example", "seeded-note", "seeded-error-text")


def _finding() -> Finding:
    return Finding(
        source="agents", finding_type=FindingType.risk, severity=Severity.high,
        title="t", entity=Entity(kind=EntityKind.app, id="a-1", name="Invented Bot"))


def test_names_appear_only_with_show_names():
    findings = [_finding()]
    default = format_findings("list_cloud_agents", findings)
    assert "risk=1" in default and "Invented Bot" not in default
    assert "Invented Bot" in format_findings("list_cloud_agents", findings, show_names=True)


def _rec(**kw) -> AgentRecord:
    base = dict(source="defender_agents", kind="coding_agent", product="Invented Bot",
                platform="LocalAgents", agent_id="ag_1.x:y", owner="owner@example.test",
                device="host-seeded", device_type="Server", identity="owner@example.test",
                auto_approve="true", reach="mcp:https://seeded.example", reach_count=1,
                last_seen="2026-12-01T00:00:00Z")
    base.update(kw)
    return AgentRecord(**base)


def _snapshot() -> Snapshot:
    cloud = dict(source="entra", kind="cloud_agent", device="", device_type="Cloud",
                 platform="CopilotStudio")
    records = (
        _rec(),
        _rec(source="entra", agent_id="sp-seeded-0001", identity="app-seeded-1",
             last_sign_in="never", **{k: v for k, v in cloud.items() if k != "source"}),
        _rec(agent_id="sp-seeded-0002", identity="", last_sign_in="", **cloud),
        _rec(agent_id="sp-seeded-0003", identity="app-seeded-3",
             last_sign_in="2026-11-01T00:00:00Z", **cloud),
        _rec(source="endpoint_process", kind="automation", agent_id="proc-0a1b2c3d",
             device_type="Workstation"),
    )
    return Snapshot(records, frozenset(READS) - {"sponsors", "grants"},
                    ("seeded-note",), "2026-12-06T12:00:00+00:00",
                    causes={"sponsors": "denied", "grants": "error:503"})


class _Unprintable:
    """A name the parser cannot turn into text, so its row counts as unreadable."""

    def __str__(self) -> str:
        raise ValueError("seeded")


def _shapes() -> Shapes:
    rows = [
        {"AgentId": "ag_1.x:y", "Name": "Invented Bot", "EntraAgentId": "SP-SEEDED-0001",
         "RawAgentInfo": {"mcpServers": [{"name": "https://seeded.example"}]}},
        {"AgentId": "a2", "AgentName": "Invented Bot", "EntraAgentId": "app-seeded-3",
         "RawAgentInfo": json.dumps({"mcpServers": {"files": {}}})},
        {"AgentId": "a3", "Name": "x", "RawAgentInfo": {"mcpServers": "not json"}},
        {"AgentId": "a4", "Name": "x", "RawAgentInfo": {}},
        {"AgentId": "a5", "Name": "gone", "LifecycleStatus": "Deleted"},
        {"AgentId": "a6", "Name": _Unprintable()},
        "not a row",
    ]
    named = {"userPrincipalName": "owner@example.test"}
    hidden = {"id": "g1", "@odata.type": "#microsoft.graph.group", "displayName": None}
    return Shapes(agent_rows=rows, identities=[{"id": "i1", "appId": "a"}, {"id": "i2"}],
                  graph_calls=12, hunting_calls=2, seconds=3.25,
                  owner_results=[(200, {"value": [named]}), (200, {"value": [hidden, hidden]}),
                                 (200, {"value": []}), (403, {})],
                  sponsor_results=[(200, {"value": [hidden]}), (500, {})])


def test_shape_report_answers_the_live_questions_with_counts_only():
    out = format_shapes(_snapshot(), _shapes())
    for secret in SECRETS:
        assert secret not in out, secret
    assert "3.2 s; 12 Graph call(s), 2 hunting call(s)" in out
    assert "not read: sponsors (denied), grants (error:503)" in out
    assert "by source: defender_agents=1, endpoint_process=1, entra=3" in out
    assert "device types: Server=1, Workstation=1" in out
    assert "Agent table rows: 7 (1 not an object)\n  left out as deleted: 1; unreadable: 1" in out
    assert "with Name: 5, with AgentName: 1" in out
    assert ("with EntraAgentId: 2; equal to a collected object id: 1, "
            "to a collected appId: 1") in out
    assert "mcpServers shape: absent=1, dict=1, list=1, no RawAgentInfo=2, str=1" in out
    assert "the get_agent echo rule accepts 4" in out
    assert "characters: letters, digits, hyphen, underscore, dot, colon; max length 14" in out
    assert "Entra last_sign_in: dated=1, never=1, not read=1" in out
    assert ("Agent identities listed: 2; carrying an appId: 1\n"
            "Owners: 2 of 4 agent(s) have at least one; 2 owner object(s) with no readable name\n"
            "Sponsors: 1 of 2 agent identit(ies) have at least one") in out


def test_id_classes_names_classes_not_ids():
    assert id_classes(["abc-1", "x y"]) == "letters, digits, hyphen, other; max length 5"
    assert id_classes([]) == "none; max length 0"


def test_notes_and_error_text_only_with_show_names():
    snap = _snapshot()
    assert "seeded-note" not in format_snapshot(snap)
    assert "seeded-note" in format_snapshot(snap, show_names=True)
    err = RuntimeError("seeded-error-text")
    assert format_error("x", err).endswith("RuntimeError")
    assert "seeded-error-text" in format_error("x", err, show_names=True)


async def test_recording_client_keeps_the_raw_rows_and_passes_results_on():
    class Fake:
        async def post(self, path, body):
            return {"results": [{"AgentId": "a"}]}

        async def get(self, path, params=None):
            return {"value": []}

        async def get_all(self, path, params=None):
            return [{"id": "i"}]

    shapes = Shapes()
    rec = _Recording(Fake(), shapes)
    assert await rec.post("/security/runHuntingQuery", {"Query": "AgentsInfo | x"}) == {
        "results": [{"AgentId": "a"}]}
    await rec.post("/security/runHuntingQuery", {"Query": "DeviceProcessEvents"})
    assert shapes.agent_rows == [{"AgentId": "a"}]
    from f0_agents_mcp.collect import AGENT_IDENTITY_PATH
    assert await rec.get_all(AGENT_IDENTITY_PATH) == [{"id": "i"}]
    assert await rec.get_all("/servicePrincipals") == [{"id": "i"}]
    assert shapes.identities == [{"id": "i"}]


async def test_request_counter_splits_hunting_from_graph_calls():
    from scripts.live_smoke_agents import _count_requests

    class Client:
        async def _request(self, method, path, **kw):
            return {}

    client, shapes = Client(), Shapes()
    _count_requests(client, shapes)
    await client._request("POST", "/security/runHuntingQuery", json_body={})
    await client._request("GET", "/servicePrincipals", params={})
    await client._request("GET", "https://graph.microsoft.com/v1.0/next-page")
    assert (shapes.hunting_calls, shapes.graph_calls) == (1, 2)


async def test_recording_client_keeps_owner_and_sponsor_results():
    class Fake:
        async def batch_get(self, urls, *, concurrency=4):
            return [(200, {"value": []}) for _ in urls]

    shapes = Shapes()
    rec = _Recording(Fake(), shapes)
    await rec.batch_get(["/servicePrincipals/a/owners?$select=id"])
    await rec.batch_get(["/servicePrincipals/a/microsoft.graph.agentIdentity/sponsors?$select=id",
                         "/servicePrincipals/b/microsoft.graph.agentIdentity/sponsors?$select=id"])
    assert len(shapes.owner_results) == 1 and len(shapes.sponsor_results) == 2
