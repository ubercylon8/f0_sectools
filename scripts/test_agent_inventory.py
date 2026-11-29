"""Offline tests for the agent inventory (no live platform touched).

Fixtures mirror the row SHAPES observed live on 2026-11-29 (values are neutral):
AgentsInfo returns RawAgentInfo as an object whose MCP lists hold JSON *strings*,
and autoApprove / trustedProcess arrive as the strings "true" / "false".
"""
from __future__ import annotations

import csv
import json

from f0_sectools_core.auth.graph import GraphError

from scripts import agent_inventory as inv

SECRET_ARG = "sk-live-0123456789abcdef0123456789abcdef"


def _defender_row(**over):
    row = {
        "AgentId": "agent-1",
        "Name": "Claude Code",
        "Platform": "LocalAgents",
        "Version": "2.1.0",
        "LifecycleStatus": "",
        "LastUpdatedDateTime": "2026-11-29T10:00:00Z",
        "RawAgentInfo": {
            "mcpServers": [json.dumps({"name": "github", "type": "http", "endpoint": "https://mcp.example"})],
            "localAgentMetadata": {
                "vendor": "Anthropic",
                "accountName": "jsmith",
                "upn": "jsmith@corp.local",
                "deviceName": "ws-01.corp.local",
                "deviceType": "Workstation",
                "autoApprove": "true",
                "trustedProcess": "true",
                "localMcps": [
                    json.dumps({
                        "name": "files",
                        "commandName": "npx",
                        "commandArgs": ["-y", "server", "--token", SECRET_ARG],
                        "transportType": "stdio",
                    })
                ],
            },
        },
    }
    row.update(over)
    return row


def test_classify_product_groups_known_products():
    assert inv.classify_product("Claude Code") == "coding_agent"
    assert inv.classify_product("VSCode GitHub Copilot Extension") == "coding_agent"
    assert inv.classify_product("Codex CLI") == "coding_agent"
    assert inv.classify_product("Claude Desktop") == "chat_app"
    assert inv.classify_product("ChatGPT Classic") == "chat_app"
    assert inv.classify_product("Ollama Desktop") == "model_runner"
    assert inv.classify_product("Something New") == "other"


def test_parse_defender_agents_maps_the_live_shape():
    [rec] = inv.parse_defender_agents([_defender_row()])
    assert rec.source == "defender_agents"
    assert rec.kind == "coding_agent"
    assert rec.product == "Claude Code"
    assert rec.owner == "jsmith@corp.local"
    assert rec.device == "ws-01.corp.local"
    assert rec.device_type == "Workstation"
    assert rec.auto_approve == "true"
    assert rec.reach_count == 2
    assert "github" in rec.reach and "files" in rec.reach


def test_parse_defender_agents_never_stores_command_arguments():
    [rec] = inv.parse_defender_agents([_defender_row()])
    assert SECRET_ARG not in json.dumps(rec.__dict__)


def test_parse_defender_agents_skips_deleted_and_accepts_string_payload():
    deleted = _defender_row(AgentId="agent-2", LifecycleStatus="Deleted")
    as_text = _defender_row(AgentId="agent-3")
    as_text["RawAgentInfo"] = json.dumps(as_text["RawAgentInfo"])
    recs = inv.parse_defender_agents([deleted, as_text])
    assert [r.agent_id for r in recs] == ["agent-3"]
    assert recs[0].owner == "jsmith@corp.local"


def test_parse_defender_agents_falls_back_to_account_name_and_unknown_approval():
    row = _defender_row()
    meta = row["RawAgentInfo"]["localAgentMetadata"]
    del meta["upn"], meta["autoApprove"]
    [rec] = inv.parse_defender_agents([row])
    assert rec.owner == "jsmith"
    assert rec.auto_approve == "unknown"


def test_is_agent_tagged_matches_platform_tags_only():
    assert inv.is_agent_tagged(["AgentCreatedBy:CopilotStudio"])
    assert inv.is_agent_tagged(["HideApp", "power-virtual-agents-1234"])
    assert inv.is_agent_tagged(["AgenticApp"])
    assert not inv.is_agent_tagged(["WindowsAzureActiveDirectoryIntegratedApp", "apiConsumer"])
    assert not inv.is_agent_tagged(None)


def test_parse_entra_agents_keeps_tagged_identities_with_reach_and_owner():
    sps = [
        {"id": "sp-1", "appId": "app-1", "displayName": "HR helper",
         "tags": ["AgentCreatedBy:CopilotStudio"], "createdDateTime": "2026-02-01T00:00:00Z"},
        {"id": "sp-2", "appId": "app-2", "displayName": "Payroll API", "tags": ["apiConsumer"]},
        {"id": "sp-3", "appId": "app-3", "displayName": "Orphan agent", "tags": ["AgenticApp"]},
    ]
    recs = inv.parse_entra_agents(
        sps,
        roles_by_sp={"sp-1": ["User Administrator"]},
        perms_by_sp={"sp-1": ["Mail.Send"]},
        owners_by_sp={"sp-1": ["owner@corp.local"]},
    )
    assert [r.agent_id for r in recs] == ["sp-1", "sp-3"]
    first, orphan = recs
    assert first.kind == "cloud_agent"
    assert first.platform == "CopilotStudio"
    assert first.owner == "owner@corp.local"
    assert first.identity == "app-1"
    assert first.reach_count == 2
    assert "role:User Administrator" in first.reach and "permission:Mail.Send" in first.reach
    assert orphan.owner == "unowned"
    assert orphan.reach_count == 0


def test_parse_process_signals_maps_deployed_tools():
    [rec] = inv.parse_process_signals([
        {"Tool": "n8n", "DeviceName": "srv-07.corp.local", "AccountName": "s-automation",
         "DeviceType": "Server", "LastSeen": "2026-11-29T09:00:00Z"}
    ])
    assert rec.source == "endpoint_process"
    assert rec.kind == "automation"
    assert rec.product == "n8n"
    assert rec.owner == "s-automation"
    assert rec.device_type == "Server"


def test_summarize_contains_counts_and_no_names():
    recs = inv.parse_defender_agents(
        [_defender_row(), _defender_row(AgentId="agent-9", Name="Claude Desktop")]
    )
    summary = inv.summarize(recs)
    assert summary["total"] == 2
    assert summary["by_kind"] == {"coding_agent": 1, "chat_app": 1}
    assert summary["auto_approve_true"] == 2
    assert summary["with_tool_servers"] == 2
    assert summary["distinct_owners"] == 1
    text = json.dumps(summary)
    assert "jsmith" not in text and "ws-01" not in text


def test_write_register_writes_private_csv_and_redacts(tmp_path):
    [rec] = inv.parse_defender_agents([_defender_row()])
    leaky = inv.AgentRecord(**{**rec.__dict__, "notes": "Bearer abcdefghijklmnopqrstuvwxyz012345"})
    csv_path, json_path = inv.write_register([leaky], tmp_path, "2026-11-29")
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8")))
    assert rows[0]["product"] == "Claude Code"
    assert rows[0]["owner"] == "jsmith@corp.local"
    assert "abcdefghijklmnopqrstuvwxyz012345" not in csv_path.read_text(encoding="utf-8")
    assert json.loads(json_path.read_text(encoding="utf-8"))[0]["agent_id"] == "agent-1"
    assert (csv_path.stat().st_mode & 0o077) == 0


class _DeniedClient:
    async def post(self, path, body):
        raise GraphError(403, "Insufficient privileges")

    async def get(self, path, params=None):
        raise GraphError(403, "Insufficient privileges")

    async def get_all(self, path, params=None):
        raise GraphError(403, "Insufficient privileges")


async def test_collectors_degrade_to_a_note_instead_of_raising():
    client = _DeniedClient()
    collectors = (
        inv.collect_defender_agents, inv.collect_process_signals, inv.collect_entra_agents,
    )
    for collect in collectors:
        records, note = await collect(client)
        assert records == []
        assert "403" in note
