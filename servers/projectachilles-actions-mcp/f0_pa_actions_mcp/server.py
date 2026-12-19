"""ProjectAchilles actions MCP server (stdio). Gated writes + 3 reads.

Companion to the read-only projectachilles-mcp server. Every write is gated:
PROJECTACHILLES_ALLOW_WRITE=true AND a fresh single-use confirmation token
(scripts/confirm_action.py --platform projectachilles). Findings are redacted
before they leave the server.
"""
from __future__ import annotations

import os
from typing import Any, Literal

from f0_sectools_core.auth.config import ProjectAchillesConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.egress.mode import announce_boundary
from f0_sectools_core.gating.actions import AuditLog, GatedAction, TokenStore
from f0_sectools_core.redaction.boundary import guarded_tool
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import Finding
from mcp.server import MCPServer

from . import tools
from .client import ProjectAchillesClient

load_platform_env("projectachilles")

mcp = MCPServer("f0-pa-actions")


def _render(findings: list[Finding]) -> list[dict[str, Any]]:
    """Dump findings and redact every payload before it leaves the server."""
    return [redact_finding(f).model_dump() for f in findings]


def _gate(name: str, cfg: ProjectAchillesConfig) -> GatedAction:
    return GatedAction(
        name,
        enabled=cfg.allow_write,
        audit=AuditLog(os.environ.get("PROJECTACHILLES_AUDIT_LOG_PATH") or None),
        token_store=TokenStore(),
        confirm_mode=cfg.confirm_mode,
    )


_ACTOR = os.environ.get("PROJECTACHILLES_AUDIT_ACTOR", "mcp-operator")

_Day = Literal[
    "", "monday", "tuesday", "wednesday", "thursday", "friday",
    "saturday", "sunday",
]


@mcp.tool()
@guarded_tool("projectachilles")
async def run_test(
    test_id: str, hostname: str = "", tag: str = "", confirmation_token: str = ""
) -> list[dict[str, Any]]:
    """Run a ProjectAchilles validation test now on ONE host OR a whole TAG/GROUP (GATED WRITE).

    Target exactly one of `hostname` (one exact agent) OR `tag`. Any request to
    run on a GROUP of hosts — "the hosts tagged X", "hosts with tag X", "the X
    group", "the same test on tag X" — is a `tag` run: pass that tag string
    straight to `tag` and the server expands it to every matching agent. Do NOT
    look up or enumerate the hosts yourself first. test_id is the test's UUID.
    Call WITHOUT confirmation_token first to preview: the intent lists the
    matched hosts and count. For a fleet the confirmation is bound to the host
    COUNT, so if the tag's membership changes before you confirm you must
    re-preview and re-approve. Requires PROJECTACHILLES_ALLOW_WRITE=true.
    """
    cfg = ProjectAchillesConfig.from_env()
    async with ProjectAchillesClient(cfg) as pa:
        return _render(
            await tools.run_test(
                pa, _gate("projectachilles.run_test", cfg),
                test_id, hostname, tag, confirmation_token, _ACTOR,
            )
        )


@mcp.tool()
@guarded_tool("projectachilles")
async def schedule_test(
    test_id: str,
    hostname: str = "",
    schedule: Literal["once", "daily", "weekly", "monthly"] = "daily",
    run_time: str = "",
    run_date: str = "",
    day: _Day = "",
    day_of_month: int = 0,
    tag: str = "",
    confirmation_token: str = "",
) -> list[dict[str, Any]]:
    """Schedule a ProjectAchilles validation test on ONE host OR a whole TAG/GROUP (GATED WRITE).

    Target exactly one of `hostname` or `tag`. Any "hosts tagged X / hosts with
    tag X / the X group" request is a `tag` run: pass the tag string straight to
    `tag` and the server expands it — do NOT look up or enumerate the hosts
    yourself. run_time is 24h HH:MM UTC. schedule=once also needs run_date
    (YYYY-MM-DD); weekly also needs day; monthly also needs day_of_month (1-31).
    Same count-bound confirmation as run_test for fleets.
    """
    cfg = ProjectAchillesConfig.from_env()
    async with ProjectAchillesClient(cfg) as pa:
        return _render(
            await tools.schedule_test(
                pa, _gate("projectachilles.schedule_test", cfg),
                test_id, hostname, schedule, run_time, run_date, day,
                day_of_month, tag, confirmation_token, _ACTOR,
            )
        )


@mcp.tool()
@guarded_tool("projectachilles")
async def set_schedule_status(
    schedule_id: str,
    status: Literal["active", "paused"],
    confirmation_token: str = "",
) -> list[dict[str, Any]]:
    """Pause (status=paused) or resume (status=active) a ProjectAchilles test
    schedule (GATED WRITE).

    Get schedule_id from list_schedules. Same two-step confirmation flow as
    run_test. Pausing is the supported way to stop a schedule (no delete).
    """
    cfg = ProjectAchillesConfig.from_env()
    async with ProjectAchillesClient(cfg) as pa:
        return _render(
            await tools.set_schedule_status(
                pa, _gate("projectachilles.set_schedule_status", cfg),
                schedule_id, status, confirmation_token, _ACTOR,
            )
        )


@mcp.tool()
@guarded_tool("projectachilles")
async def cancel_tasks(
    task_id: str = "",
    status: Literal["pending", "assigned", "running", "completed", "failed", "expired"] = "pending",
    search: str = "",
    confirmation_token: str = "",
) -> list[dict[str, Any]]:
    """Cancel ProjectAchilles test tasks (GATED WRITE). Pass EITHER task_id (one
    task) OR a status/search filter to bulk-cancel a run's tasks in one action
    (e.g. status=pending cancels all pending). Bulk confirmation is bound to the
    matched task COUNT; >200 matches is refused. Same two-step confirmation as
    run_test."""
    cfg = ProjectAchillesConfig.from_env()
    async with ProjectAchillesClient(cfg) as pa:
        return _render(
            await tools.cancel_tasks(
                pa, _gate("projectachilles.cancel_tasks", cfg),
                task_id, status, search, confirmation_token, _ACTOR,
            )
        )


@mcp.tool()
@guarded_tool("projectachilles")
async def list_schedules(
    status: Literal["", "active", "paused", "completed"] = "",
) -> list[dict[str, Any]]:
    """List ProjectAchilles recurring test schedules (read-only).

    Scheduled future runs — not past results (use list_test_executions on the
    read server for those). status '' = all.
    """
    cfg = ProjectAchillesConfig.from_env()
    async with ProjectAchillesClient(cfg) as pa:
        return _render(await tools.list_schedules(pa, status))


@mcp.tool()
@guarded_tool("projectachilles")
async def get_task_status(task_id: str) -> list[dict[str, Any]]:
    """One-shot status check for a ProjectAchilles test-run task (read-only).

    One task by task_id (from run_test). If still running, report that status
    and do not call again until the user asks. On completion, returns the run's
    OUTCOME (bundle verdict or pass/not-passed) — no need to check again or call
    list_test_executions.
    """
    cfg = ProjectAchillesConfig.from_env()
    async with ProjectAchillesClient(cfg) as pa:
        return _render(await tools.get_task_status(pa, task_id))


@mcp.tool()
@guarded_tool("projectachilles")
async def list_tasks(
    status: Literal["", "pending", "assigned", "running", "completed", "failed", "expired"] = "",
    search: str = "",
    limit: int = 25,
) -> list[dict[str, Any]]:
    """List ProjectAchilles test tasks and their lifecycle status (read).

    status filters by task state; search matches test name or hostname. One call
    returns all matching tasks (N per-host rows) — use instead of calling
    get_task_status once per task."""
    cfg = ProjectAchillesConfig.from_env()
    async with ProjectAchillesClient(cfg) as pa:
        return _render(await tools.list_tasks(pa, status, search, limit))


def main() -> None:
    announce_boundary("projectachilles")
    mcp.run()


if __name__ == "__main__":
    main()
