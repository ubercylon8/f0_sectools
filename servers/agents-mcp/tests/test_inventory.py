"""Offline tests for the agent-table merge and the snapshot (fakes, no network)."""
from __future__ import annotations

import json
import re
from datetime import UTC, datetime

from f0_agents_mcp import inventory
from f0_agents_mcp.records import AgentRecord, parse_defender_agents
from f0_sectools_core.auth.graph import GraphError

ID_A = "11111111-1111-1111-1111-111111111111"


def _cloud(agent_id=ID_A, reach="role:Some Reader"):
    return AgentRecord(
        source="entra", kind="cloud_agent", product="Seeded bot", platform="CopilotStudio",
        agent_id=agent_id, owner="unowned", device="", device_type="Cloud", identity="app-1",
        auto_approve="unknown", reach=reach, reach_count=1, last_seen="")


def _row(**over):
    row = {"AgentId": "row-1", "Name": "Seeded agent", "Platform": "CopilotStudio",
           "RawAgentInfo": {"mcpServers": [json.dumps({"name": "files"})]}}
    row.update(over)
    return row


def test_agent_table_row_with_matching_entra_id_is_merged_not_duplicated():
    [row] = parse_defender_agents([_row(EntraAgentId=ID_A)])  # no device in this row
    out = inventory.merge_agent_table([row], [_cloud()])
    assert len(out) == 1
    assert "mcp:files" in out[0].reach and "role:Some Reader" in out[0].reach
    assert out[0].reach_count == 2
    assert "also in Defender's agent table" in out[0].notes
    assert not [r for r in out if r.source == "defender_agents"]


def test_agent_table_row_without_device_or_identity_is_a_cloud_agent():
    [row] = parse_defender_agents([_row(EntraAgentId="")])
    out = inventory.merge_agent_table([row], [_cloud()])
    assert len(out) == 2
    only = out[1]
    assert only.kind == "cloud_agent" and only.platform == "CopilotStudio"
    # nothing about its directory status was read; the tools add the identity note
    # from the snapshot's coverage (test_agents_truthfulness, I3)
    assert only.status == "unknown"


def test_agent_table_row_with_a_device_stays_an_endpoint_agent():
    raw = {"localAgentMetadata": {"deviceName": "host-seeded"}}
    [row] = parse_defender_agents([_row(RawAgentInfo=raw, EntraAgentId=ID_A)])
    out = inventory.merge_agent_table([row], [_cloud()])
    assert [r.agent_id for r in out] == ["row-1", ID_A]


def test_device_row_with_entra_id_stays_endpoint_and_both_records_point_at_each_other():
    raw = {"localAgentMetadata": {"deviceName": "host-seeded", "autoApprove": "true"}}
    [row] = parse_defender_agents([_row(RawAgentInfo=raw, EntraAgentId=ID_A)])
    out = inventory.merge_agent_table([row], [_cloud()])
    assert len(out) == 2
    endpoint = next(r for r in out if r.source == "defender_agents")
    cloud = next(r for r in out if r.source == "entra")
    assert f"has Entra identity {ID_A}" in endpoint.notes
    assert f"also on a device in Defender's agent table ({row.agent_id})" in cloud.notes
    assert endpoint.device == "host-seeded" and endpoint.auto_approve == "true"


def test_agent_name_column_falls_back_to_agentname():
    [a] = parse_defender_agents([_row(Name=None, AgentName="Documented name")])
    assert a.product == "Documented name"


def test_process_id_holds_no_account_or_device_name():
    pid = inventory.process_id("n8n", "host-seeded", "acct-seeded")
    assert re.fullmatch(r"proc-[0-9a-f]{8}", pid)
    assert pid == inventory.process_id("n8n", "host-seeded", "acct-seeded")


def test_instructions_and_command_arguments_never_reach_a_record():
    raw = {"localAgentMetadata": {"deviceName": "host-seeded", "localMcps": [
        json.dumps({"name": "files", "commandArgs": ["--token", "seeded-secret"]})]}}
    [rec] = parse_defender_agents([_row(Instructions="seeded-prompt", RawAgentInfo=raw)])
    text = repr(rec)
    assert "seeded-prompt" not in text and "seeded-secret" not in text
    assert "mcp:files" in text


class _Fake:
    """Routes hunting and Graph calls; ``deny`` lists fragments that answer 403."""

    def __init__(self, deny=()):
        self.deny = tuple(deny)

    def _check(self, text):
        if any(d in text for d in self.deny):
            raise GraphError(403, "Insufficient privileges")

    async def post(self, path, body):
        query = body["Query"]
        if "AgentsInfo" in query:
            self._check("AgentsInfo")
            return {"results": [_row(EntraAgentId="sp-agent")]}
        self._check("DeviceProcessEvents")
        return {"results": [{"Tool": "n8n", "DeviceName": "host-seeded",
                             "AccountName": "acct-seeded", "DeviceType": "Server"}]}

    async def get_all(self, path, params=None):
        self._check(path)
        if path == "/servicePrincipals":
            return [{"id": "sp-agent", "appId": "app-agent", "displayName": "Seeded bot",
                     "tags": ["power-virtual-agents-1"], "createdDateTime": "2026-01-01T00:00:00Z"}]
        return []

    async def get(self, path, params=None):
        self._check(path)
        return {"value": []}

    async def batch_get(self, urls, *, concurrency=4):
        self._check(urls[0])
        return [(200, {"value": []}) for _ in urls]


NOW = datetime(2026, 12, 6, 12, 0, tzinfo=UTC)


async def test_snapshot_lists_only_the_reads_that_succeeded():
    snap = await inventory.collect_snapshot(
        _Fake(deny=("reports/", "oauth2PermissionGrants", "DeviceProcessEvents")), now=NOW)
    assert snap.coverage == set(inventory.READS) - {"sign_ins", "grants", "process_signals"}
    assert len(snap.notes) == 3
    assert set(inventory.READ_PERMISSION) == set(inventory.READS)
    assert snap.collected_at == "2026-12-06T12:00:00+00:00"
    assert [r.kind for r in snap.records] == ["cloud_agent"]  # table row merged, no process rows


async def test_snapshot_gives_process_signals_a_hashed_id():
    snap = await inventory.collect_snapshot(_Fake(), now=NOW)
    assert snap.coverage == set(inventory.READS) and snap.notes == ()
    [proc] = [r for r in snap.records if r.source == "endpoint_process"]
    assert re.fullmatch(r"proc-[0-9a-f]{8}", proc.agent_id)
