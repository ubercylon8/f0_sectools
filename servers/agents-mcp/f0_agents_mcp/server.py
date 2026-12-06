"""Agents MCP server (stdio). Read-only inventory of AI agents.

Credentials come from the AGENTS_* environment (typically a `.env.agents`
file). Only a placeholder tool is registered so far; real tools are added later.
"""
from __future__ import annotations

from typing import Any

from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.redaction.boundary import guarded_tool
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Finding,
    FindingType,
    Severity,
)
from mcp.server import MCPServer

# Locate .env.agents by searching upward from the working directory (no-op if absent).
load_platform_env("agents")

mcp = MCPServer("f0-agents")


def _render(findings: list[Finding]) -> list[dict[str, Any]]:
    """Dump findings and redact every payload before it leaves the server."""
    return [redact_finding(f).model_dump() for f in findings]


@mcp.tool()
@guarded_tool("agents")
async def get_agent_summary() -> list[dict[str, Any]]:
    """Placeholder that a later task replaces with the real agent summary."""
    return _render([
        Finding(
            source="agents",
            finding_type=FindingType.posture,
            severity=Severity.info,
            title="Agent inventory: collection not built yet",
            entity=Entity(kind=EntityKind.tenant, id="agents"),
        )
    ])


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
