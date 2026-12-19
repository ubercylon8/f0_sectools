"""Agents MCP server (stdio). Read-only inventory of the AI agents a tenant shows.

Credentials come from the AGENTS_* environment (a `.env.agents` file). One
snapshot (Defender's agent table and process signals, plus the Entra reads) is
collected through Microsoft Graph, kept for five minutes and shared by the four
tools, which are pure views over it. Every payload is redacted before it leaves.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.egress.mode import announce_boundary
from f0_sectools_core.redaction.boundary import guarded_tool
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import Finding
from mcp.server import MCPServer

from . import tools
from .inventory import Snapshot, SnapshotCache, collect_snapshot

# Locate .env.agents by searching upward from the working directory (no-op if absent).
load_platform_env("agents")

mcp = MCPServer("f0-agents")
_cache = SnapshotCache()


def _render(findings: list[Finding]) -> list[dict[str, Any]]:
    """Dump findings and redact every payload before it leaves the server."""
    return [redact_finding(f).model_dump() for f in findings]


async def _collect() -> Snapshot:
    cfg = PlatformConfig.from_env("AGENTS")
    async with GraphClient(cfg) as gc:
        return await collect_snapshot(gc)


async def _snapshot() -> Snapshot:
    return await _cache.get(_collect)


def _now() -> datetime:
    return datetime.now(UTC)


@mcp.tool()
@guarded_tool("agents")
async def get_agent_summary() -> list[dict[str, Any]]:
    """Count the tenant's AI agents by kind and source, and how many each risk rule matches.

    Counts only: it does not list the agents.
    The two list tools show which agents.
    """
    return _render(tools.get_agent_summary(await _snapshot(), _now()))


@mcp.tool()
@guarded_tool("agents")
async def list_endpoint_agents(
    kind: Literal["all", "coding_agent", "chat_app", "model_runner", "automation", "other"] = "all",
    risk: Literal["any", "auto_approve", "on_server", "has_tool_servers"] = "any",
    limit: int = 25,
) -> list[dict[str, Any]]:
    """List the AI tools found on devices, an inventory and not a hunt.

    Highest severity first. kind is the type of tool. risk keeps agents that run tools
    without asking their user (auto_approve), are on a server (on_server), or are
    connected to tool servers (has_tool_servers).
    """
    return _render(tools.list_endpoint_agents(await _snapshot(), _now(), kind, risk, limit))


@mcp.tool()
@guarded_tool("agents")
async def list_cloud_agents(
    risk: Literal["any", "unowned", "privileged", "tenant_wide_grant", "idle", "disabled"] = "any",
    limit: int = 25,
) -> list[dict[str, Any]]:
    """List the tenant's AI agents in Entra (agent identities and agent-tagged service
    principals), all of them or only those one risk rule matches.

    Not every service principal or application. risk keeps agents with no owner (unowned),
    a privileged role or permission that could take over the tenant (privileged),
    a tenant-wide grant (tenant_wide_grant), 90 days without sign-in while holding roles,
    permissions or grants (idle), or disabled.
    """
    return _render(tools.list_cloud_agents(await _snapshot(), _now(), risk, limit))


@mcp.tool()
@guarded_tool("agents")
async def get_agent(agent_id: str) -> list[dict[str, Any]]:
    """Show one AI agent with its complete reach, for an agent_id copied from a list.

    agent_id is the id exactly as a list printed it.
    """
    return _render(tools.get_agent(await _snapshot(), _now(), agent_id))


def main() -> None:
    announce_boundary("agents")
    mcp.run()


if __name__ == "__main__":
    main()
