"""Live smoke test for the Entra MCP server against a real tenant.

Usage:
    1. Copy servers/entra-mcp/.env.entra.example to ./.env.entra and fill in
       ENTRA_TENANT_ID / ENTRA_CLIENT_ID / ENTRA_CLIENT_SECRET.
    2. uv run python scripts/live_smoke_entra.py [--shape] [user-sign-in-name-or-object-id]

Calls each read tool against live Microsoft Graph and prints REDACTED findings.
Secrets are never printed. A missing permission/license shows up as a posture
finding (graceful degradation), not a crash.

With --shape nothing from the tenant is printed: no title, no name, no figure. Each
call becomes one line saying how many findings came back and what kind of value each
summary field holds, followed by yes/no answers about the platform's filters (is a
filter on the initiating user honoured, do the name filters ignore case). Use it when
the output will be read by someone, or something, that should not see tenant data.
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
from datetime import UTC, datetime, timedelta
from typing import Any

from f0_entra_mcp import tools
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.env import load_platform_env
from f0_sectools_core.auth.graph import GraphClient, odata_quote
from f0_sectools_core.paging import is_row
from f0_sectools_core.redaction.redact import redact_finding

AUDITS = "/auditLogs/directoryAudits"
_COUNT = re.compile(r"(at least )?\d+")
_NAMED_COUNT = re.compile(r".+: (at least )?\d+")


def _value_kind(value: str) -> str:
    """What kind of value a summary field holds, never the value."""
    if _COUNT.fullmatch(value):
        return "count"
    if value in ("not read", "yes", "no"):
        return value.replace(" ", "-")
    if _NAMED_COUNT.fullmatch(value):
        return "name:count"
    return "text"


def shape_line(label: str, findings: list[Any]) -> str:
    """One line for a call, holding no title, name or figure from the tenant."""
    if not findings:
        return f"{label}: findings=0"
    head = findings[0]
    kinds = " ".join(
        f"{e.key}={_value_kind(e.value)}" for e in head.evidence if e.key != "part"
    )
    return (
        f"{label}: findings={'1' if len(findings) == 1 else 'several'} "
        f"rows={'yes' if any(is_row(f) for f in findings[1:]) else 'no'} "
        f"first={head.finding_type.value} [{kinds}]"
    )


def _error(e: Exception) -> str:
    # Not the message: the platform's error text can repeat a filter value back.
    return f"error {type(e).__name__} {getattr(e, 'status', '')}".rstrip()


async def _has_rows(coro: Any) -> str:
    try:
        findings = await coro
    except Exception as e:  # noqa: BLE001 - a smoke script reports and goes on
        return _error(e)
    return "rows" if any(is_row(f) for f in findings[1:]) else "no rows"


async def _both_cases(make: Any, value: str) -> str:
    """Does a tool call find rows for a value as the log stores it, and in another case?"""
    return (
        f"as stored: {await _has_rows(make(value))}; "
        f"other case: {await _has_rows(make(value.swapcase()))}"
    )


async def filter_checks(gc: Any) -> list[str]:
    """What the mocks could not settle about the platform's filters, as short answers.

    Values to filter on are taken from the log itself and never printed.
    """
    since = (datetime.now(UTC) - timedelta(hours=168)).strftime("%Y-%m-%dT%H:%M:%SZ")
    window = f"activityDateTime ge {since}"
    try:
        # Up to 1,000 records: on a busy tenant the newest few hundred can all be an
        # application's, and the checks need one change made by a user.
        sample, _ = await gc.get_up_to(AUDITS, {"$filter": window, "$top": 1000}, cap=1000)
    except Exception as e:  # noqa: BLE001
        return [f"filter checks: the audit log read failed ({_error(e)})"]
    records = [r for r in sample if isinstance(r, dict)]
    if not records:
        return ["filter checks: no directory changes in the last 7 days to test with"]
    times = [str(r.get("activityDateTime") or "") for r in records]
    out = [
        "audit log, no $orderby: "
        + ("newest first" if times == sorted(times, reverse=True) else "NOT newest first")
    ]

    def changes(**kw: str) -> Any:
        return tools.list_directory_changes(gc, hours_back=168, limit=5, **kw)

    users = [(r.get("initiatedBy") or {}).get("user") or {} for r in records]
    user = next((u for u in users if u.get("id") and u.get("userPrincipalName")), None)
    if user:
        uid = str(user["id"])
        try:
            got = (await gc.get(AUDITS, params={
                "$filter": f"{window} and initiatedBy/user/id eq {odata_quote(uid)}",
                "$top": 100,
            })).get("value") or []
            others = sum(
                ((r.get("initiatedBy") or {}).get("user") or {}).get("id") != uid for r in got
            )
            answer = "no rows" if not got else "ignored" if others else "honoured"
        except Exception as e:  # noqa: BLE001
            answer = _error(e)
        out.append(f"platform filter initiatedBy/user/id eq: {answer}")
        out.append("tool actor = a user's sign-in name. " + await _both_cases(
            lambda v: changes(actor=v), str(user["userPrincipalName"])))
    else:
        out.append("no change made by a user in the sample: user actor not tested")

    apps = [(r.get("initiatedBy") or {}).get("app") or {} for r in records]
    app = next((a for a in apps if a.get("displayName")), None)
    if app:
        out.append("tool actor = an application's name. " + await _both_cases(
            lambda v: changes(actor=v), str(app["displayName"])))
    else:
        out.append("no change made by an application in the sample: not tested")

    targets = [t for r in records for t in r.get("targetResources") or [] if isinstance(t, dict)]
    named = next((t for t in targets if t.get("userPrincipalName")), None)
    if named:
        out.append("tool target = a user's sign-in name. " + await _both_cases(
            lambda v: changes(target=v), str(named["userPrincipalName"])))
    else:
        out.append("no user target in the sample: not tested")
    shown = next(
        (t for t in targets if t.get("displayName") and not t.get("userPrincipalName")), None
    )
    if shown:
        out.append("tool target = a display name. " + await _both_cases(
            lambda v: changes(target=v), str(shown["displayName"])))
    else:
        out.append("no target with only a display name in the sample: not tested")

    # The read that decides whether an "Add member to group" is raised.
    role_groups = await tools._role_assignable_groups(gc)
    out.append(
        "role-assignable groups: "
        + ("not read" if role_groups is None else "read" if role_groups else "read, none")
    )

    try:
        sign_ins = await tools.list_sign_ins(gc, hours_back=168, limit=5)
    except Exception as e:  # noqa: BLE001
        return [*out, f"sign-in checks: the read failed ({_error(e)})"]
    row = next((f for f in sign_ins[1:] if is_row(f)), None)
    if row is None:
        return [*out, "no sign-in rows in the last 7 days: sign-in filters not tested"]
    address = next((e.value for e in row.evidence if e.key == "address"), "")
    out.append("tool sign-ins by ip_address: " + await _has_rows(
        tools.list_sign_ins(gc, ip_address=address, hours_back=168, limit=5)))
    if row.entity and row.entity.name:
        out.append("tool sign-ins by user. " + await _both_cases(
            lambda v: tools.list_sign_ins(gc, user=v, hours_back=168, limit=5),
            str(row.entity.name)))
    return out


def _show(label: str, findings) -> None:
    print(f"\n=== {label}: {len(findings)} finding(s) ===")
    for f in findings[:10]:  # cap console output
        print(json.dumps(redact_finding(f).model_dump(), indent=2, default=str))
    if len(findings) > 10:
        print(f"... ({len(findings) - 10} more)")


async def main() -> None:
    load_platform_env("entra")
    args = [a for a in sys.argv[1:] if a != "--shape"]
    shape = "--shape" in sys.argv[1:]
    cfg = PlatformConfig.from_env("ENTRA")  # raises clearly if creds missing
    if not shape:
        print(f"Tenant {cfg.tenant_id[:8]}…  client {cfg.client_id[:8]}…  (secrets not shown)")
    # Optional first argument: a sign-in name or object id to run get_user_risk on.
    # Without one, the first user list_risky_users returns (so the at-risk path and its
    # detections filter run), falling back to an invented name for the "No Entra user" path.
    user = args[0] if args else ""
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
                findings = await coro
            except Exception as e:  # noqa: BLE001 — smoke test: report and continue
                # Not the message: the platform's error text can repeat a filter value
                # (a real sign-in name) back.
                print(f"\n=== {label}: ERROR ===\n{_error(e).removeprefix('error ')}")
                continue
            if shape:
                print(shape_line(label, findings))
            else:
                _show(label, findings)
        if shape:
            print("\n".join(await filter_checks(gc)))


if __name__ == "__main__":
    asyncio.run(main())
