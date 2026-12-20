"""Tenable MCP server (stdio). Read-only tools over the Tenable VM Workbenches API.

Findings are redacted before they leave the server.
"""
from __future__ import annotations

from typing import Any, Literal

from f0_sectools_core.auth.config import TenableConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.egress.mode import announce_boundary
from f0_sectools_core.redaction.boundary import guarded_tool
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import Finding
from mcp.server import MCPServer

from . import crypto, tools
from .client import TenableClient

load_platform_env("tenable")

mcp = MCPServer("f0-tenable")


def _render(findings: list[Finding]) -> list[dict[str, Any]]:
    return [redact_finding(f).model_dump() for f in findings]


def _client() -> TenableClient:
    return TenableClient(TenableConfig.from_env())


@mcp.tool()
@guarded_tool("tenable")
async def get_vulnerability_summary() -> list[dict[str, Any]]:
    """Tenable environment-wide vulnerability posture — counts by severity.

    Use for "what's our exposure / overall vulnerability posture" questions.
    Returns one posture finding with per-severity instance counts.
    """
    async with _client() as tio:
        return _render(await tools.get_vulnerability_summary(tio))


@mcp.tool()
@guarded_tool("tenable")
async def list_top_vulnerabilities(
    severity_min: Literal["low", "medium", "high", "critical"] = "high", limit: int = 10
) -> list[dict[str, Any]]:
    """Tenable worst vulnerabilities to fix first — ranked by severity then VPR.

    severity_min: low|medium|high|critical (default high). Use for
    "what should we patch first / top risks" questions.
    """
    async with _client() as tio:
        return _render(await tools.list_top_vulnerabilities(tio, severity_min, limit))


@mcp.tool()
@guarded_tool("tenable")
async def list_assets(hostname: str = "", limit: int = 25) -> list[dict[str, Any]]:
    """Tenable asset inventory — hosts Tenable has scanned.

    Optional hostname substring filter. Use to find or enumerate assets; for a
    specific host's vulnerabilities use get_asset_vulnerabilities.
    """
    async with _client() as tio:
        return _render(await tools.list_assets(tio, hostname, limit))


@mcp.tool()
@guarded_tool("tenable")
async def get_asset_vulnerabilities(
    asset: str,
    severity_min: Literal["low", "medium", "high", "critical"] = "high",
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Tenable vulnerabilities on ONE host. `asset` is a hostname, IP, or asset UUID.

    Use for "what's wrong with host X / vulnerabilities on X". severity_min:
    low|medium|high|critical (default high).
    """
    async with _client() as tio:
        return _render(
            await tools.get_asset_vulnerabilities(tio, asset, severity_min, limit))


@mcp.tool()
@guarded_tool("tenable")
async def get_vulnerability_info(plugin_id: str) -> list[dict[str, Any]]:
    """Tenable detail for one plugin/vulnerability: CVSS, VPR, description, remediation.

    Use to explain a specific Tenable plugin id or get its fix.
    """
    async with _client() as tio:
        return _render(await tools.get_vulnerability_info(tio, plugin_id))


@mcp.tool()
@guarded_tool("tenable")
async def list_vulnerability_assets(plugin_id: str, limit: int = 25) -> list[dict[str, Any]]:
    """List the hosts affected by a specific Tenable vulnerability (plugin_id).

    Use after list_top_vulnerabilities to see WHICH assets carry a finding.
    """
    async with _client() as tio:
        return _render(await tools.list_vulnerability_assets(tio, plugin_id, limit))


@mcp.tool()
@guarded_tool("tenable")
async def list_scans(limit: int = 25) -> list[dict[str, Any]]:
    """Tenable scan inventory — each scan's status and last-run time (coverage freshness)."""
    async with _client() as tio:
        return _render(await tools.list_scans(tio, limit))


@mcp.tool()
@guarded_tool("tenable")
async def get_cryptography_exposure(
    max_age_days: int = 30, limit: int = 25
) -> list[dict[str, Any]]:
    """Cryptography exposure seen by Tenable's network scans, for post-quantum planning: hosts still offering TLS 1.0 or 1.1, hosts offering TLS 1.2 without 1.3, certificates with short keys or weak hashes, and weak SSH key exchange. Only hosts seen within `max_age_days` count. The first finding is the summary with the counts."""  # noqa: E501
    async with _client() as tio:
        return _render(await crypto.get_cryptography_exposure(tio, max_age_days, limit))


def main() -> None:
    announce_boundary("tenable")
    mcp.run()


if __name__ == "__main__":
    main()
