"""Live smoke test for the Entra MCP server against a real tenant.

Usage:
    1. Copy servers/entra-mcp/.env.entra.example to ./.env.entra and fill in
       ENTRA_TENANT_ID / ENTRA_CLIENT_ID / ENTRA_CLIENT_SECRET.
    2. uv run python scripts/live_smoke_entra.py [user-sign-in-name-or-object-id]

Calls each read tool against live Microsoft Graph and prints REDACTED findings.
Secrets are never printed. A missing permission/license shows up as a posture
finding (graceful degradation), not a crash.
"""
from __future__ import annotations

import asyncio
import json
import sys

from f0_entra_mcp import tools
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.redaction.redact import redact_finding

load_platform_env("entra")


def _show(label: str, findings) -> None:
    print(f"\n=== {label}: {len(findings)} finding(s) ===")
    for f in findings[:10]:  # cap console output
        print(json.dumps(redact_finding(f).model_dump(), indent=2, default=str))
    if len(findings) > 10:
        print(f"... ({len(findings) - 10} more)")


async def main() -> None:
    cfg = PlatformConfig.from_env("ENTRA")  # raises clearly if creds missing
    print(f"Tenant {cfg.tenant_id[:8]}…  client {cfg.client_id[:8]}…  (secrets not shown)")
    # Optional first argument: a sign-in name or object id to run get_user_risk on.
    # Without one, the first user list_risky_users returns (so the at-risk path and its
    # detections filter run), falling back to an invented name for the "No Entra user" path.
    user = sys.argv[1] if len(sys.argv) > 1 else ""
    async with GraphClient(cfg) as gc:
        if not user:
            try:
                risky = await tools.list_risky_users(gc, limit=1)
            except Exception as e:  # noqa: BLE001 - a smoke script reports and goes on
                print(f"list_risky_users raised {type(e).__name__}; no default user")
                risky = []
            first = next(
                (f.entity.name or f.entity.id for f in risky
                 if f.entity and (f.entity.name or f.entity.id)),
                "",
            )
            user = first or "no.such.user@smoke-test.example.invalid"
            print(f"get_user_risk target: {'first risky user' if first else 'invented name'}")
        for label, coro in [
            ("get_user_risk", tools.get_user_risk(gc, user)),
            ("list_risky_users", tools.list_risky_users(gc, limit=5)),
            ("list_risk_detections", tools.list_risk_detections(gc, limit=5)),
            ("list_conditional_access_policies", tools.list_conditional_access_policies(gc)),
            (
                "list_privileged_role_assignments",
                tools.list_privileged_role_assignments(gc, limit=25),
            ),
            ("get_mfa_registration", tools.get_mfa_registration(gc, "all", limit=5)),
            ("list_sign_ins", tools.list_sign_ins(gc, limit=5)),
            (
                "list_sign_ins failed",
                tools.list_sign_ins(gc, outcome="failed", hours_back=168, limit=5),
            ),
            (
                "list_sign_ins user",
                tools.list_sign_ins(gc, user=user, hours_back=168, limit=5),
            ),
            (
                "list_sign_ins non-interactive",
                tools.list_sign_ins(gc, kind="non_interactive", limit=5),
            ),
            (
                "list_directory_changes",
                tools.list_directory_changes(gc, hours_back=168, limit=5),
            ),
            (
                "list_directory_changes roles",
                tools.list_directory_changes(gc, category="roles", hours_back=720, limit=5),
            ),
        ]:
            try:
                _show(label, await coro)
            except Exception as e:  # noqa: BLE001 — smoke test: report and continue
                # Not the message: the platform's error text can repeat a filter value
                # (a real sign-in name) back.
                status = getattr(e, "status", "")
                print(f"\n=== {label}: ERROR ===\n{type(e).__name__} {status}".rstrip())


if __name__ == "__main__":
    asyncio.run(main())
