"""Entra ID MCP server (stdio). Read-only tools over Microsoft Graph.

Each tool loads credentials from the ENTRA_* environment (typically a
`.env.entra` file), opens a short-lived Graph client, maps the result to
findings, and redacts every payload before returning it to the agent.
"""
from __future__ import annotations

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

# Locate .env.entra by searching upward from the working directory (no-op if absent).
load_platform_env("entra")

mcp = MCPServer("f0-entra")


def _render(findings: list[Finding]) -> list[dict[str, Any]]:
    """Dump findings and redact every payload before it leaves the server."""
    return [redact_finding(f).model_dump() for f in findings]


@mcp.tool()
@guarded_tool("entra")
async def list_risky_users(
    limit: int = 25, state: Literal["active", "all"] = "active"
) -> list[dict[str, Any]]:
    """List Entra ID Protection risky users, newest first (requires Entra ID P2).

    Defaults to state="active" — only users still at risk. Use state="all" to
    include dismissed/remediated/confirmed-safe users, which Entra retains
    indefinitely and which are usually already handled.
    """
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(await tools.list_risky_users(gc, limit, state))


@mcp.tool()
@guarded_tool("entra")
async def get_user_risk(user: str) -> list[dict[str, Any]]:
    """Risk for ONE user: at risk or not, with their active detections. `user` is a sign-in name (name@domain) or an object id. Use for "is this user risky"; use list_risky_users for "who is risky"."""  # noqa: E501
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(await tools.get_user_risk(gc, user))


@mcp.tool()
@guarded_tool("entra")
async def list_risk_detections(
    limit: int = 25, state: Literal["active", "all"] = "active"
) -> list[dict[str, Any]]:
    """List Entra ID Protection risk detections, newest first (requires Entra ID P2).

    Defaults to state="active" — only detections still at risk. Use state="all"
    to include dismissed/remediated/confirmed-safe detections, which are usually
    already handled.
    """
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(await tools.list_risk_detections(gc, limit, state))


@mcp.tool()
@guarded_tool("entra")
async def list_conditional_access_policies(limit: int = 25) -> list[dict[str, Any]]:
    """List Conditional Access policies, flagging disabled and report-only ones.

    The first finding is a summary with counts by state and the number of enabled policies
    that require MFA for all users and that block legacy authentication; each policy carries
    its grant controls and scope. Returns one bounded page.
    """
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(await tools.list_conditional_access_policies(gc, limit))


@mcp.tool()
@guarded_tool("entra")
async def list_privileged_role_assignments(limit: int = 25) -> list[dict[str, Any]]:
    """List directory role assignments, highlighting critical privileged roles.

    Critical roles first; returns one bounded page with a "more available" note.
    The first finding is a summary with the counts from every assignment.
    """
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(await tools.list_privileged_role_assignments(gc, limit))


@mcp.tool()
@guarded_tool("entra")
async def get_mfa_registration(
    scope: Literal["admins", "all"] = "admins", limit: int = 25
) -> list[dict[str, Any]]:
    """MFA coverage across the tenant: how many users and how many administrators are able to use MFA, which methods are registered, and the accounts that are not able to (`scope`: administrators only, or all users). The first finding is the summary with the counts."""  # noqa: E501
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(await tools.get_mfa_registration(gc, scope, limit))


@mcp.tool()
@guarded_tool("entra")
async def list_directory_changes(
    category: Literal["all", "roles", "applications", "users", "groups", "policy"] = "all",
    actor: str = "",
    target: str = "",
    hours_back: float = 24,
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Changes made to the Entra directory itself, newest first: role assignments, application credentials and consents, user and group changes, policy edits, with who made each one. Filter by `category`, by `actor` (who made the change) or by `target` (what was changed). The first finding is a summary with counts. Not file, mail or sign-in activity."""  # noqa: E501
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(
            await tools.list_directory_changes(gc, category, actor, target, hours_back, limit)
        )


@mcp.tool()
@guarded_tool("entra")
async def list_sign_ins(
    user: str = "",
    ip_address: str = "",
    outcome: Literal["all", "failed", "succeeded"] = "all",
    kind: Literal["interactive", "non_interactive"] = "interactive",
    hours_back: float = 24,
    limit: int = 25,
) -> list[dict[str, Any]]:
    """Entra sign-in log, newest first: who signed in, from which address and country, to which application, and whether it succeeded. Filter by `user` (sign-in name or object id) or `ip_address`. The first finding is a summary with counts. Use for one account's or one address's sign-in history; use list_risk_detections for what Identity Protection flagged. Cloud sign-ins only: for logons on a device, use the Defender hunt tool."""  # noqa: E501
    cfg = PlatformConfig.from_env("ENTRA")
    async with GraphClient(cfg) as gc:
        return _render(
            await tools.list_sign_ins(gc, user, ip_address, outcome, kind, hours_back, limit)
        )


def main() -> None:
    announce_boundary("entra")
    mcp.run()


if __name__ == "__main__":
    main()
