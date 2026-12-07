"""Offline tests for the agent record parsers (no live platform touched).

Fixtures mirror the row SHAPES observed live on 2026-11-29 (values are neutral):
AgentsInfo returns RawAgentInfo as an object whose MCP lists hold JSON *strings*,
and autoApprove / trustedProcess arrive as the strings "true" / "false".
"""
from __future__ import annotations

import json
import re

import pytest
from f0_agents_mcp import records as inv

# Deliberately low-entropy: a realistic-looking value here trips the secret scanner.
SECRET_ARG = "sk-live-" + "x" * 32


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


def test_classify_product_covers_the_names_a_live_run_showed():
    coding = ["Qwen Code", "Claude Code", "Codex CLI", "VSCode Codex Extension",
              "VSCode Claude Code Extension", "VSCode GitHub Copilot Extension",
              "Antigravity Desktop", "OpenCode"]
    chat = ["Claude Desktop", "ChatGPT Classic", "Perplexity Desktop"]
    runner = ["Ollama Desktop", "LM Studio", "VS Code Windows AI Studio Extension",
              "VS Code AI Foundry Extension"]
    for kind, names in (("coding_agent", coding), ("chat_app", chat), ("model_runner", runner)):
        for name in names:
            assert inv.classify_product(name) == kind, name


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



MS_TENANT = "f8cdef31-a31e-4b4a-93e4-5f571e91255a"


def test_blueprint_label_never_exposes_a_tenant_owned_name():
    studio = {"displayName": "Microsoft Copilot Studio agent identity blueprint",
              "appOwnerOrganizationId": MS_TENANT}
    builtin = {"displayName": "Conditional Access Agent", "appOwnerOrganizationId": MS_TENANT}
    ours = {"displayName": "Corp payroll blueprint", "appOwnerOrganizationId": "tenant-1"}
    assert inv.blueprint_label(studio) == "CopilotStudio"
    assert inv.blueprint_label(builtin) == "Conditional Access Agent"
    assert inv.blueprint_label(ours) == "tenant blueprint"
    assert inv.blueprint_label(None) == "unknown blueprint"


def test_accountable_party_counts_a_sponsor_and_marks_it():
    assert inv.accountable_party([], []) == "unowned"
    assert inv.accountable_party(["o@corp.local"], []) == "o@corp.local"
    assert inv.accountable_party([], ["s@corp.local"]) == "sponsor:s@corp.local"


def test_parse_entra_agents_includes_untagged_agent_identities():
    sps = [{"id": "sp-9", "appId": "app-9", "displayName": "Leave bot", "tags": [],
            "agentIdentityBlueprintId": "bp-1", "accountEnabled": False,
            "createdDateTime": "2026-06-01T00:00:00Z"}]
    [rec] = inv.parse_entra_agents(
        sps, {}, {}, {},
        sponsors_by_sp={"sp-9": ["sponsor@corp.local"]},
        delegated_by_sp={"sp-9": ["Runtime.All"]},
        agent_user_roles_by_sp={"sp-9": ["Some Reader"]},
        blueprints={"bp-1": {"displayName": "Microsoft Copilot Studio agent identity blueprint",
                             "appOwnerOrganizationId": MS_TENANT}},
    )
    assert rec.platform == "CopilotStudio"
    assert rec.owner == "sponsor:sponsor@corp.local"
    assert rec.status == "disabled"
    assert rec.reach == "delegated:Runtime.All; agent-user; agent-user-role:Some Reader"
    assert rec.reach_count == 3


# Changed by the final-review fix (I8): a "://" name keeps scheme and host[:port]
# only, so every URL path is gone; "" is "unnamed"; "@token@host" is no longer an
# npm name. Added: ";", length, path secret, flag and assignment cases.
SERVER_NAMES = [
    ("https://seeded.example/mcp?key=seeded-secret", "https://seeded.example"),
    ("https://user:seeded-pass@seeded.example:8443/mcp#frag", "https://seeded.example:8443"),
    ("files", "files"), ("github", "github"), ("", "unnamed"),
    ("seeded.example/mcp?key=x", "seeded.example/mcp"),
    ("https://host:99999/mcp?key=s", "https://host:99999"),
    ("https://host:abc/x?key=s", "https://host:abc"),
    ("host:8080/mcp?key=s", "host:8080/mcp"),
    ("user:pw@host/x", "host/x"),
    ("https://user:pw@host/x#frag", "https://host"),
    ("https://[bad/x?key=s", "https://[bad"),
    ("//u:p@h/x?k=v", "//h/x"),
    ("a://b://u:p@h/x?q", "a://b:"),
    ("https://ghp_seededtoken@github.example/org/repo", "https://github.example"),
    ("http://h/p/u:p@x?k=v", "http://h"),
    ("@scope/server", "@scope/server"),
    ("@scope/server@1.2.3", "@scope/server@1.2.3"),
    ("@scope/server?key=s", "@scope/server"),
    ("@u:p@h/x", "h/x"),
    ("@token@host", "host"),
    ("files; role:Global Administrator", "files role:Global Administrator"),
    ("https://mcp.example/sse/sk-live-seeded", "https://mcp.example"),
    ("server --api-key=seeded", "server"),
    ("npx -y server --api-key=seeded-secret", "npx"),
    ("server --token seeded-secret", "server"),
    ("KEY=seeded node x.js", "unnamed"),
    ("x" * 5000, "x" * 120),
]

_NPM = re.compile(r"^@[\w.-]+/[\w.-]+(@[\w.\-+]+)?$")


def _cut(name):
    return name.split("?")[0].split("#")[0]


def _npm_style(name):
    return bool(_NPM.match(_cut(name).strip()))


def _holds_property(raw, out):
    tokens = out.split()
    return ("?" not in out and "#" not in out and ";" not in out and len(out) <= 120
            and ("@" not in out or _npm_style(raw))
            and not any(t.startswith("-") or "=" in t for t in tokens)
            and ("://" not in out or "/" not in out.split("://", 1)[1]))


@pytest.mark.parametrize(("raw", "kept"), SERVER_NAMES, ids=range(len(SERVER_NAMES)))
def test_tool_server_url_loses_its_query_userinfo_and_fragment(raw, kept):
    assert inv._safe_name(raw) == kept


def test_tool_server_name_keeps_a_name_through_the_parser():
    assert inv._server_names([{"name": "https://user:pw@h/x?k=v"}, {"name": "files"}]) == [
        "https://h", "files"]


def test_tool_server_name_never_holds_query_fragment_or_userinfo():
    for raw, _ in SERVER_NAMES:
        assert _holds_property(raw, inv._safe_name(raw)), raw


def test_tool_server_name_brute_force_never_keeps_a_credential():
    names = [f"{pre}{user}{host}{path}{suffix}{tail}"
             for pre in ("", "//", "https://", "a://b://", "@")
             for user in ("", "u@", "u:p@", "seeded-secret@")
             for host in ("h", "h:8443")
             for path in ("", "/x", "/x/u:p@y", "/sse/seeded-secret")
             for suffix in ("", "?k=seeded-secret", "#seeded-secret")
             for tail in ("", " --key=seeded-secret", "; role:Global Administrator")]
    assert len(names) >= 200
    for raw in names:
        out = inv._safe_name(raw)
        assert _holds_property(raw, out), raw
        if "://" in raw:
            assert "seeded-secret" not in out, raw
        else:
            # Without a scheme a "/" path is a display name, kept (lossy rules
            # only drop userinfo there); every other place is stripped.
            assert "seeded-secret" not in out.replace("/sse/seeded-secret", ""), raw


def test_parsed_record_holds_no_url_secret():
    row = _defender_row(RawAgentInfo={"localAgentMetadata": {
        "upn": "jsmith@corp.local", "deviceName": "ws-01", "deviceType": "Server",
        "localMcps": [json.dumps({
            "name": "https://seeded.example/mcp?key=seeded-secret",
            "commandArgs": ["--token", "seeded-secret-2"]}),
            json.dumps({"name": "https://user:seeded-pass@seeded.example/x"})]}})
    [rec] = inv.parse_defender_agents([row])
    text = repr(rec)
    # both names reduce to the same scheme and host, so one entry is kept
    assert rec.reach == "mcp:https://seeded.example"
    for secret in ("seeded-secret", "seeded-secret-2", "seeded-pass"):
        assert secret not in text
