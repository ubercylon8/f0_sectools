"""ProjectAchilles MCP server (stdio). Read-only tools over the PA REST API.

Findings are redacted before they leave the server.
"""
from __future__ import annotations

from typing import Any, Literal

from f0_sectools_core.auth.config import ProjectAchillesConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.egress.mode import announce_boundary
from f0_sectools_core.redaction.boundary import guarded_tool
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import Finding
from mcp.server import MCPServer

from . import tools
from .client import ProjectAchillesClient

load_platform_env("projectachilles")

mcp = MCPServer("f0-projectachilles")


def _render(findings: list[Finding]) -> list[dict[str, Any]]:
    return [redact_finding(f).model_dump() for f in findings]


def _client() -> ProjectAchillesClient:
    return ProjectAchillesClient(ProjectAchillesConfig.from_env())


@mcp.tool()
@guarded_tool("projectachilles")
async def get_defense_score(
    days: int = 30, over_time: bool = False, interval: str = "day"
) -> list[dict[str, Any]]:
    """ProjectAchilles defense score — how well controls block/detect simulated attacks.

    over_time=false (default) returns the CURRENT score (a snapshot). over_time=true
    returns the TREND over the period — use it for any "improving", "declining",
    "over time", "history", "day by day", or "hour by hour" question.
    interval (day|hour) is IGNORED unless over_time=true — asking for an hourly or
    daily breakdown means you want the trend, so set BOTH.
    """
    async with _client() as pa:
        if over_time:
            return _render(await tools.get_defense_score_trend(pa, days, interval))
        # interval is passed through so the snapshot path can REPORT that it was
        # ignored — a small model that sets interval="hour" but leaves over_time
        # false is asking for a trend and would otherwise get a snapshot silently.
        return _render(await tools.get_defense_score(pa, days, interval))


@mcp.tool()
@guarded_tool("projectachilles")
async def get_weak_techniques(days: int = 30, limit: int = 10) -> list[dict[str, Any]]:
    """Lowest-scoring MITRE techniques — where defenses most often fail."""
    async with _client() as pa:
        return _render(await tools.get_weak_techniques(pa, days, limit))


@mcp.tool()
@guarded_tool("projectachilles")
async def list_test_executions(
    days: int = 7, limit: int = 25,
    test: str = "", tag: str = "", hostname: str = "",
) -> list[dict[str, Any]]:
    """Test RESULTS / outcomes — how test runs actually did, per host (NOT the test
    catalog; for "which tests exist" use find_tests). Use for "results for test X",
    "how did the <tag> fleet do", "recent executions that were not blocked". Pass
    `test` (a test name), `tag` (a fleet), and/or `hostname` to scope the results to
    one run. Two kinds (see the `check_kind` evidence): attack simulations — blocked
    vs NOT blocked; cyber-hygiene control checks — passed vs not passed. Bundle runs
    roll up into one per-run COMPLIANT/NON-COMPLIANT finding (X/Y controls)."""
    async with _client() as pa:
        return _render(await tools.list_test_executions(pa, days, limit, test, tag, hostname))


@mcp.tool()
@guarded_tool("projectachilles")
async def list_risk_acceptances(
    status: Literal["active", "revoked"] = "active", limit: int = 50
) -> list[dict[str, Any]]:
    """Risks deliberately accepted (not remediated). status: active|revoked."""
    async with _client() as pa:
        return _render(await tools.list_risk_acceptances(pa, status, limit))


@mcp.tool()
@guarded_tool("projectachilles")
async def list_agents(
    status: str | None = None, online_only: bool = False, limit: int = 50
) -> list[dict[str, Any]]:
    """List ProjectAchilles test agents (endpoints): hostname, OS, status."""
    async with _client() as pa:
        return _render(await tools.list_agents(pa, status, online_only, limit))


@mcp.tool()
@guarded_tool("projectachilles")
async def get_fleet_health() -> list[dict[str, Any]]:
    """ProjectAchilles validation-agent fleet health: attack-simulation agents online/offline.

    The ProjectAchilles breach-&-attack-simulation validation fleet — not LimaCharlie
    endpoint sensors (use get_org_overview) or Microsoft tenant posture (use get_secure_score).
    """
    async with _client() as pa:
        return _render(await tools.get_fleet_health(pa))


@mcp.tool()
@guarded_tool("projectachilles")
async def find_tests(
    by: Literal["technique", "actor", "tactic", "category", "tag", "keyword"],
    value: str,
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Search the ProjectAchilles TEST CATALOG — the library of tests that CAN be run,
    not run history (use list_test_executions for history). by selects the dimension:
    technique|actor|tactic|category|tag|keyword. Returns a match count plus the matching
    tests (name, MITRE techniques, threat actor, OS, severity)."""
    async with _client() as pa:
        return _render(await tools.find_tests(pa, by, value, limit))


@mcp.tool()
@guarded_tool("projectachilles")
async def get_test(test_id: str) -> list[dict[str, Any]]:
    """Full detail for ONE specific test — use for "what does test X cover / do",
    "details on the <name> test". Returns description, OS/target, complexity, tactics,
    tags, MITRE techniques. test_id is a test uuid or an exact test name (to SEARCH or
    LIST across many tests use find_tests instead)."""
    async with _client() as pa:
        return _render(await tools.get_test(pa, test_id))


def main() -> None:
    announce_boundary("projectachilles")
    mcp.run()


if __name__ == "__main__":
    main()
