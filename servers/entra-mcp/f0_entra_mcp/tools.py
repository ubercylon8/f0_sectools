"""Microsoft Entra ID read tools -> findings.

Read-only. Every tool catches a Graph 403 and returns a posture finding naming
the missing permission (or required license), so a partially-configured tenant
still produces actionable guidance instead of failing.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from f0_sectools_core.auth.graph import GraphClient, GraphError, odata_quote
from f0_sectools_core.graph_errors import map_graph_error
from f0_sectools_core.paging import (
    PART_KEY,
    clamp_limit,
    more_available_finding,
    summary_finding,
)
from f0_sectools_core.redaction.redact import names_secret
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Severity,
)

_RISK = {
    "none": Severity.info,
    "low": Severity.low,
    "medium": Severity.medium,
    "high": Severity.high,
}

# Directory roles treated as the highest privilege when found assigned.
_CRITICAL_ROLES = {
    "Global Administrator",
    "Privileged Role Administrator",
    "Privileged Authentication Administrator",
    "Security Administrator",
    "Application Administrator",
    "Cloud Application Administrator",
}


def _risk(value: str) -> Severity:
    return _RISK.get(str(value).lower(), Severity.info)


# Entra keeps every user/detection it has ever scored in these collections, so a
# dismissed or remediated entry from years ago is returned alongside a live one.
# Unfiltered and unordered, a real tenant's first page was 64% already-handled
# entries with a median age over five years, burying a one-day-old active risk.
# "active" is what the tool's name implies; "all" keeps the history reachable.
_ACTIVE_RISK_FILTER = "riskState eq 'atRisk' or riskState eq 'confirmedCompromised'"


def _risk_params(limit: int, state: str, order_by: str) -> dict[str, Any]:
    """Query params for a risk collection: newest first, active-only by default."""
    params: dict[str, Any] = {"$top": limit, "$orderby": f"{order_by} desc"}
    if state != "all":
        params["$filter"] = _ACTIVE_RISK_FILTER
    return params


async def list_risky_users(
    gc: GraphClient, limit: int = 25, state: str = "active"
) -> list[Finding]:
    limit = clamp_limit(limit)
    try:
        page = await gc.get(
            "/identityProtection/riskyUsers",
            params=_risk_params(limit, state, "riskLastUpdatedDateTime"),
        )
    except GraphError as e:
        finding = map_graph_error(e, "entra", "IdentityRiskyUser.Read.All", "Entra risky users")
        if finding:
            return [finding]
        raise
    raw = page.get("value", [])
    has_more = bool(page.get("@odata.nextLink"))
    out: list[Finding] = []
    for u in raw:
        upn = u.get("userPrincipalName") or u.get("id", "unknown")
        out.append(
            Finding(
                source="entra",
                finding_type=FindingType.risk,
                severity=_risk(u.get("riskLevel", "none")),
                title=f"Risky user: {upn}",
                entity=Entity(
                    kind=EntityKind.user, id=str(u.get("id", "")), name=u.get("userPrincipalName")
                ),
                evidence=[Evidence(key="risk_state", value=str(u.get("riskState", "")))],
                recommended_action=RecommendedAction(
                    summary="Review sign-in risk; consider risk-based CA or a password reset."
                ),
                observed_at=u.get("riskLastUpdatedDateTime"),
            )
        )
    out = out[:limit]
    if has_more:
        out.append(more_available_finding("entra", shown=len(out)))
    return out


def _detection_finding(d: dict[str, Any]) -> Finding:
    upn = d.get("userPrincipalName") or d.get("id", "unknown")
    event = d.get("riskEventType", "risk detection")
    return Finding(
        source="entra",
        finding_type=FindingType.risk,
        severity=_risk(d.get("riskLevel", "none")),
        title=f"Risk detection: {event} ({upn})",
        entity=Entity(
            kind=EntityKind.user,
            id=str(d.get("userId", "")),
            name=d.get("userPrincipalName"),
        ),
        evidence=[
            Evidence(key="risk_state", value=str(d.get("riskState", ""))),
            Evidence(key="detected_at", value=str(d.get("detectedDateTime", ""))),
        ],
        recommended_action=RecommendedAction(
            summary="Investigate the detection; correlate with sign-in logs."
        ),
        observed_at=d.get("detectedDateTime"),
    )


async def list_risk_detections(
    gc: GraphClient, limit: int = 25, state: str = "active"
) -> list[Finding]:
    limit = clamp_limit(limit)
    try:
        page = await gc.get(
            "/identityProtection/riskDetections",
            params=_risk_params(limit, state, "detectedDateTime"),
        )
    except GraphError as e:
        finding = map_graph_error(e, "entra", "IdentityRiskEvent.Read.All", "Entra risk detections")
        if finding:
            return [finding]
        raise
    raw = page.get("value", [])
    has_more = bool(page.get("@odata.nextLink"))
    out: list[Finding] = [_detection_finding(d) for d in raw]
    out = out[:limit]
    if has_more:
        out.append(more_available_finding("entra", shown=len(out)))
    return out


_AUTH_STRENGTH = "authentication strength"
_LEGACY_CLIENT_APPS = {"exchangeActiveSync", "other"}
_REPORT_ONLY = "enabledforreportingbutnotenforced"


def _as_dict(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str_list(value: Any) -> list[str]:
    return [x for x in value if isinstance(x, str)] if isinstance(value, list) else []


# The conditions that narrow a policy, as (words shown, Graph field), in the order shown.
_CA_CONDITIONS = (
    ("sign-in risk", "signInRiskLevels"),
    ("user risk", "userRiskLevels"),
    ("insider risk", "insiderRiskLevels"),
    ("locations", "locations"),
    ("platforms", "platforms"),
    ("devices", "devices"),
    ("auth flows", "authenticationFlows"),
)


def _present(value: Any) -> bool:
    """A condition field is set: a non-empty list or string, or an object with anything set."""
    if isinstance(value, dict):
        return any(_present(v) for v in value.values())
    if isinstance(value, str):
        # Graph spells "nothing set" as the string "none" on some fields (transferMethods).
        return value.strip().lower() not in ("", "none")
    if isinstance(value, list):
        return bool(value)
    return value is not None and value is not False


def _ca_flags(policy: dict[str, Any]) -> dict[str, str]:
    """What one policy does, as flat strings. Pure: a policy dict in, evidence values out.

    Describes the policy whatever its state (the summary applies state). Anything missing
    or oddly typed reads as the empty case: no controls, not all users, all client apps.
    """
    grant = _as_dict(policy.get("grantControls"))
    cond = _as_dict(policy.get("conditions"))
    users = _as_dict(cond.get("users"))

    controls = _str_list(grant.get("builtInControls"))
    mfa_like = [c for c in controls if c in ("mfa",)]
    if grant.get("authenticationStrength"):
        controls = [*controls, _AUTH_STRENGTH]
        mfa_like.append(_AUTH_STRENGTH)
    # Named in grant_controls, but neither one is MFA.
    if grant.get("termsOfUse"):
        controls = [*controls, "terms of use"]
    if grant.get("customAuthenticationFactors"):
        controls = [*controls, "custom factor"]
    # Graph's default operator is AND.
    operator = "OR" if str(grant.get("operator") or "").upper() == "OR" else "AND"
    grant_controls = f" {operator} ".join(controls) if controls else "none"

    requires_mfa = (
        bool(mfa_like)
        and "block" not in controls
        and (len(controls) == 1 or operator == "AND" or len(mfa_like) == len(controls))
    )

    apps = _str_list(cond.get("clientAppTypes"))
    client_apps = "all" if not apps or "all" in apps else ", ".join(apps)
    blocks_legacy = (
        "block" in controls and bool(apps) and all(a in _LEGACY_CLIENT_APPS for a in apps)
    )

    excluded = sum(
        len(_str_list(users.get(k))) for k in ("excludeUsers", "excludeGroups", "excludeRoles")
    )
    all_apps = "All" in _str_list(_as_dict(cond.get("applications")).get("includeApplications"))
    narrowed = [words for words, field in _CA_CONDITIONS if _present(cond.get(field))]
    return {
        "grant_controls": grant_controls,
        "requires_mfa": str(requires_mfa).lower(),
        "all_users": str("All" in _str_list(users.get("includeUsers"))).lower(),
        "excluded": str(excluded),
        "all_apps": str(all_apps).lower(),
        "conditions": ", ".join(narrowed) or "none",
        "client_apps": client_apps,
        "blocks_legacy_auth": str(blocks_legacy).lower(),
    }


def _ca_summary(counts: dict[str, int]) -> Finding:
    total = counts["policies_total"]
    noun = "policy" if total == 1 else "policies"
    return summary_finding(
        "entra",
        f"Conditional access: {total} {noun} ({counts['enabled']} enabled, "
        f"{counts['report_only']} report-only, {counts['disabled']} disabled)",
        [Evidence(key=k, value=str(v)) for k, v in counts.items()],
        "enabled_mfa_all_users counts enabled policies that require MFA for all users on all "
        "applications with no extra condition (risk, location, platform, device); exclusions "
        "are not weighed: read each policy's excluded. enabled_blocking_legacy_auth counts "
        "enabled policies that block only the legacy client app types; read each one's "
        "all_users, all_apps and excluded for whom it covers. "
        "A report-only or disabled policy enforces nothing.",
    )


async def list_conditional_access_policies(gc: GraphClient, limit: int = 25) -> list[Finding]:
    limit = clamp_limit(limit)
    try:
        raw = await gc.get_all("/identity/conditionalAccess/policies")
    except GraphError as e:
        finding = map_graph_error(e, "entra", "Policy.Read.All", "conditional access policies")
        if finding:
            return [finding]
        raise
    out: list[Finding] = []
    counts = dict.fromkeys(
        ("policies_total", "enabled", "report_only", "disabled",
         "enabled_mfa_all_users", "enabled_blocking_legacy_auth"), 0
    )
    counts["policies_total"] = len(raw)
    for p in raw:
        state = str(p.get("state", "")).lower()
        flags = _ca_flags(p)
        if state == "disabled":
            sev = Severity.medium
            note = "Policy is DISABLED — confirm this is intentional."
            counts["disabled"] += 1
        elif state == _REPORT_ONLY:
            sev = Severity.low
            note = "Policy is report-only — not enforced."
            counts["report_only"] += 1
        else:
            sev = Severity.info
            note = "Policy is enabled."
        if state == "enabled":
            counts["enabled"] += 1
            counts["enabled_mfa_all_users"] += (
                flags["requires_mfa"] == "true"
                and flags["all_users"] == "true"
                and flags["all_apps"] == "true"
                and flags["conditions"] == "none"
            )
            counts["enabled_blocking_legacy_auth"] += flags["blocks_legacy_auth"] == "true"
        out.append(
            Finding(
                source="entra",
                finding_type=FindingType.misconfig if sev != Severity.info else FindingType.posture,
                severity=sev,
                title=f"CA policy: {p.get('displayName', 'policy')} [{state or 'unknown'}]",
                entity=Entity(
                    kind=EntityKind.policy, id=str(p.get("id", "")), name=p.get("displayName")
                ),
                evidence=[
                    Evidence(key="state", value=state or "unknown"),
                    *(Evidence(key=k, value=v) for k, v in flags.items()),
                ],
                recommended_action=RecommendedAction(summary=note),
            )
        )
    # The summary counts every policy; the rows are one bounded page (a large tenant's
    # full set is tens of thousands of tokens), with a note carrying the real total.
    # Disabled first, then report-only: a page cut in the platform's order can leave
    # every policy the summary flags off it.
    out.sort(key=lambda f: {Severity.medium: 0, Severity.low: 1}.get(f.severity, 2))
    rows = out[:limit]
    result = [_ca_summary(counts), *rows]
    if len(out) > limit:
        result.append(more_available_finding(
            "entra", shown=len(rows), total=len(out),
            hint="Disabled and report-only policies are listed first. Raise limit "
            "(max 100) for the rest.",
        ))
    return result



def _holder_key(role: str) -> str:
    return "holders_" + role.lower().replace(" ", "_")


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


async def _eligible_count(gc: GraphClient) -> tuple[str, str]:
    """(count or "not read", extra hint). Never raises: eligibility is an optional read."""
    try:
        schedules = await gc.get_all("/roleManagement/directory/roleEligibilitySchedules")
    except GraphError as e:
        if e.status == 403:
            return "not read", (
                "Eligible assignments were not read: the application may not read PIM "
                "eligibility (RoleEligibilitySchedule.Read.Directory or "
                "RoleManagement.Read.Directory), or the tenant has no PIM licence "
                "(Entra ID P2 or Governance)."
            )
        return "not read", (
            f"Eligible assignments were not read: the read failed (HTTP {e.status}); "
            "this is not a missing permission."
        )
    return str(len(schedules)), ""


def _role_summary(
    total: int,
    holders: dict[str, set[str]],
    groups: set[str],
    eligible: tuple[str, str],
) -> Finding:
    """The leading finding: every number is counted over all assignments, never the page."""
    # Global Administrator first, then the other critical roles alphabetically.
    # The Global Administrator count is always shown, 0 included.
    ordered = sorted(
        {*holders, "Global Administrator"}, key=lambda r: (r != "Global Administrator", r)
    )
    per_principal: dict[str, int] = {}
    for role in ordered:
        for pid in holders.get(role, set()):
            per_principal[pid] = per_principal.get(pid, 0) + 1
    global_admins = len(holders.get("Global Administrator", set()))
    evidence = [Evidence(key="assignments_total", value=str(total))]
    evidence += [
        Evidence(key=_holder_key(r), value=str(len(holders.get(r, set())))) for r in ordered
    ]
    multi = sum(1 for n in per_principal.values() if n > 1)
    evidence += [
        Evidence(key="multi_role_principals", value=str(multi)),
        Evidence(key="group_holders", value=str(len(groups))),
        Evidence(key="eligible_assignments", value=eligible[0]),
    ]
    hint = (
        "Counts are over every active assignment, not the rows shown. A holder is a distinct "
        "principal; a group counts once and its members are not counted. "
        "Eligible (PIM) assignments are counted separately."
    )
    if eligible[1]:
        hint += " " + eligible[1]
    return summary_finding(
        "entra",
        f"Role assignments: {_plural(total, 'active assignment')}, "
        f"{_plural(global_admins, 'Global Administrator')}",
        evidence,
        hint,
    )


async def list_privileged_role_assignments(gc: GraphClient, limit: int = 25) -> list[Finding]:
    # Graph permits only ONE $expand per query, so resolve role names from a
    # separate roleDefinitions lookup and expand only `principal` on assignments.
    limit = clamp_limit(limit)
    perm = "RoleManagement.Read.Directory"
    try:
        defs = await gc.get_all("/roleManagement/directory/roleDefinitions")
        raw = await gc.get_all(
            "/roleManagement/directory/roleAssignments", params={"$expand": "principal"}
        )
    except GraphError as e:
        finding = map_graph_error(e, "entra", perm, "privileged role assignments")
        if finding:
            return [finding]
        raise
    role_names = {d.get("id"): d.get("displayName", "directory role") for d in defs}
    out: list[Finding] = []
    holders: dict[str, set[str]] = {}  # critical role -> distinct principal ids
    groups: set[str] = set()  # critical-role holders that are groups
    for i, a in enumerate(raw):
        role = role_names.get(a.get("roleDefinitionId"), "directory role")
        principal = a.get("principal") or {}
        is_group = str(principal.get("@odata.type", "")).lower().endswith(".group")
        pid = str(principal.get("id") or a.get("principalId") or f"unknown-{i}")
        if role in _CRITICAL_ROLES:
            holders.setdefault(role, set()).add(pid)
            if is_group:
                groups.add(pid)
        who = (
            principal.get("userPrincipalName")
            or principal.get("displayName")
            or principal.get("id", "unknown")
        )
        sev = Severity.high if role in _CRITICAL_ROLES else Severity.medium
        out.append(
            Finding(
                source="entra",
                finding_type=FindingType.posture,
                severity=sev,
                title=f"{role} assigned to {who}" + (" (group)" if is_group else ""),
                entity=Entity(kind=EntityKind.user, id=str(principal.get("id", "")), name=who),
                evidence=[Evidence(key="role", value=str(role))],
                recommended_action=RecommendedAction(
                    summary="Confirm this assignment is required; prefer PIM eligibility."
                ),
            )
        )
    summary = _role_summary(len(raw), holders, groups, await _eligible_count(gc))
    # Critical roles first, then cap output to keep payloads small-model-safe:
    # a tenant's full assignment set can be hundreds of findings (>100 KB), past a
    # small model's runtime output cap, which silently truncates it. Return one
    # bounded page of rows after the summary, plus a note carrying the real total.
    out.sort(key=lambda f: 0 if f.severity == Severity.high else 1)
    total_rows = len(out)
    rows = out[:limit]
    result = [summary, *rows]
    if total_rows > limit:
        result.append(more_available_finding("entra", shown=len(rows), total=total_rows))
    return result


_GUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_AT_RISK_STATES = {"atrisk", "confirmedcompromised"}
_DETECTION_CAP = 10


def _posture(title: str, evidence: list[Evidence], entity: Entity | None = None) -> Finding:
    """A leading answer finding for get_user_risk, marked part=summary."""
    return Finding(
        source="entra",
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=title,
        entity=entity,
        evidence=[Evidence(key=PART_KEY, value="summary"), *evidence],
    )


async def _detections_for(gc: GraphClient, user_id: str) -> tuple[list[Finding], str]:
    """Up to ten active detections for one user plus an honest count.

    Asks for one more than the cap so a full page is told apart from an exact ten:
    the count is "10+" whenever more than ten exist (or Graph offers a next page).
    Any Graph failure is "not read": the caller still has the risk answer.
    """
    try:
        page = await gc.get(
            "/identityProtection/riskDetections",
            params={
                "$top": _DETECTION_CAP + 1,
                "$orderby": "detectedDateTime desc",
                "$filter": f"userId eq {odata_quote(user_id)} and ({_ACTIVE_RISK_FILTER})",
            },
        )
    except GraphError:
        return [], "not read"
    raw = page.get("value", [])
    rows = [_detection_finding(d) for d in raw[:_DETECTION_CAP]]
    if len(raw) > _DETECTION_CAP:
        return rows, f"{_DETECTION_CAP}+"
    if page.get("@odata.nextLink"):
        return rows, f"{len(raw)}+"
    return rows, str(len(raw))


def _shown(user: str) -> str:
    """The input as echoed in a title: at most 80 characters."""
    return user[:80]


def _is_sign_in_name(user: str) -> bool:
    local, at, domain = user.partition("@")
    return bool(local and at and domain) and not any(c.isspace() or c == "\\" for c in user)


async def _record_answer(
    gc: GraphClient, record: dict[str, Any], fallback_name: str, fallback_id: str
) -> list[Finding]:
    """The answer for a risk record Graph returned: at risk (with detections) or not."""
    name = record.get("userPrincipalName") or fallback_name
    record_id = str(record.get("id") or fallback_id)
    entity = Entity(kind=EntityKind.user, id=record_id, name=name)
    state = str(record.get("riskState", ""))
    updated = str(record.get("riskLastUpdatedDateTime", ""))
    if state.lower() in _AT_RISK_STATES:
        level = str(record.get("riskLevel", "none"))
        rows, count = await _detections_for(gc, record_id) if record_id else ([], "not read")
        action = "Review sign-in risk; consider risk-based CA or a password reset."
        if count == "not read":
            action += " The active detections were not read; do not report none."
        head = Finding(
            source="entra",
            finding_type=FindingType.risk,
            severity=_risk(level),
            title=f"At risk: {name}",
            entity=entity,
            evidence=[
                Evidence(key=PART_KEY, value="summary"),
                Evidence(key="risk_level", value=level),
                Evidence(key="risk_state", value=state),
                Evidence(key="risk_updated", value=updated),
                Evidence(key="active_detections", value=count),
            ],
            recommended_action=RecommendedAction(summary=action),
            observed_at=record.get("riskLastUpdatedDateTime"),
        )
        return [head, *rows]
    return [
        _posture(
            f"No active risk: {name}",
            [
                Evidence(key="risk_state", value=state),
                Evidence(key="risk_updated", value=updated),
            ],
            entity,
        )
    ]


async def _risk_record_by_id(gc: GraphClient, user_id: str) -> dict[str, Any] | None:
    """The risk record at /riskyUsers/{id}; None on a 404. `user_id` must be a GUID."""
    try:
        return await gc.get(f"/identityProtection/riskyUsers/{user_id}")
    except GraphError as e:
        if e.status != 404:
            raise
        return None


async def get_user_risk(gc: GraphClient, user: str) -> list[Finding]:
    user = (user or "").strip()
    is_id = bool(_GUID.fullmatch(user))
    if not is_id and not _is_sign_in_name(user):
        return [
            _posture(
                f"Cannot look up '{_shown(user)}': give a sign-in name (name@domain) "
                "or an object id",
                [],
            )
        ]

    # 1. The risk record. A name is only ever a $filter value, never a path segment.
    try:
        if is_id:
            record = await _risk_record_by_id(gc, user)
        else:
            page = await gc.get(
                "/identityProtection/riskyUsers",
                params={"$filter": f"userPrincipalName eq {odata_quote(user)}", "$top": 1},
            )
            values = page.get("value", [])
            record = values[0] if values else None
    except GraphError as e:
        finding = map_graph_error(e, "entra", "IdentityRiskyUser.Read.All", "Entra risky users")
        if finding:
            return [finding]
        raise

    if record is not None:
        return await _record_answer(gc, record, user, user if is_id else "")

    # 2. No record: does the user exist at all?
    try:
        if is_id:
            try:
                found: dict[str, Any] | None = await gc.get(
                    f"/users/{user}", params={"$select": "id,userPrincipalName"}
                )
            except GraphError as e:
                if e.status != 404:
                    raise
                found = None
        else:
            page = await gc.get(
                "/users",
                params={
                    "$filter": f"userPrincipalName eq {odata_quote(user)}",
                    "$select": "id,userPrincipalName",
                    "$top": 1,
                },
            )
            values = page.get("value", [])
            found = values[0] if values else None
    except GraphError as e:
        return [
            _posture(
                f"No risk record for {_shown(user)}; could not confirm the user exists",
                [
                    Evidence(key="risk_state", value="none"),
                    Evidence(
                        key="user_lookup",
                        value="not permitted" if e.status == 403 else "failed",
                    ),
                ],
                Entity(
                    kind=EntityKind.user, id=user if is_id else "", name=None if is_id else user
                ),
            )
        ]
    if found is None:
        return [
            _posture(
                f"No Entra user {_shown(user)}", [Evidence(key="user_lookup", value="not found")]
            )
        ]
    name = found.get("userPrincipalName") or user
    found_id = str(found.get("id") or "")

    # 3. The by-name read found nothing but the user exists. The name filter may simply have
    # missed (case, a renamed UPN): ask for the record by object id before saying "no risk".
    if not is_id and _GUID.fullmatch(found_id):
        try:
            record = await _risk_record_by_id(gc, found_id)
        except GraphError as e:
            # Keep what is known: the user exists and the by-name read found no record.
            # The same permission had just worked for that read, so a 403 here is not
            # reported as that permission missing.
            how = "was not permitted" if e.status == 403 else "failed"
            return [
                _posture(
                    f"No risk record found for {_shown(name)} by sign-in name; "
                    f"the re-check by object id {how}",
                    [
                        Evidence(key="risk_state", value="none"),
                        Evidence(
                            key="risk_recheck",
                            value="not permitted" if e.status == 403 else "failed",
                        ),
                    ],
                    Entity(kind=EntityKind.user, id=found_id, name=name),
                )
            ]
        if record is not None:
            return await _record_answer(gc, record, name, found_id)
    return [
        _posture(
            f"No active risk: {name}",
            [Evidence(key="risk_state", value="none")],
            Entity(kind=EntityKind.user, id=found_id, name=name),
        )
    ]


# --- MFA registration ---------------------------------------------------------
#
# Every count comes from one report, userRegistrationDetails with $count, so the counts
# and the listed accounts cannot disagree (the tenant-wide feature report gives different
# totals and cannot count administrators). Guests are counted apart: their MFA usually
# lives in their home tenant, so they would swamp the "cannot use MFA" figure.

_NOT_READ = "not read"
_MFA_DETAILS = "/reports/authenticationMethods/userRegistrationDetails"
_MFA_METHODS = (
    "/reports/authenticationMethods/"
    "usersRegisteredByMethod(includedUserTypes='all',includedUserRoles='all')"
)
_ADMINS_NOT_CAPABLE = "isAdmin eq true and isMfaCapable eq false"
_MEMBERS_NOT_CAPABLE = "userType eq 'member' and isMfaCapable eq false"
_MFA_COUNTS = (
    ("members_total", "userType eq 'member'"),
    ("members_mfa_capable", "userType eq 'member' and isMfaCapable eq true"),
    ("members_not_mfa_capable", _MEMBERS_NOT_CAPABLE),
    ("members_mfa_registered", "userType eq 'member' and isMfaRegistered eq true"),
    ("admins_total", "isAdmin eq true"),
    ("admins_not_mfa_capable", _ADMINS_NOT_CAPABLE),
    ("guests_total", "userType eq 'guest'"),
    ("guests_not_mfa_capable", "userType eq 'guest' and isMfaCapable eq false"),
)
_MFA_SCOPES = ("admins", "all")


async def _mfa_count(gc: GraphClient, flt: str) -> str:
    """The platform's own count for a filter; "not read" when the page carries none.

    The page asked for is one record. Its length is never the answer.
    """
    page = await gc.get(_MFA_DETAILS, params={"$count": "true", "$top": 1, "$filter": flt})
    n = page.get("@odata.count")
    if isinstance(n, bool) or not isinstance(n, int) or n < 0:
        return _NOT_READ
    return str(n)


async def _mfa_method_evidence(gc: GraphClient) -> list[Evidence]:
    try:
        report = await gc.get(_MFA_METHODS)
    except GraphError:
        return [Evidence(key="method_counts_source", value=_NOT_READ)]
    counts: list[tuple[str, int]] = []
    for m in report.get("userRegistrationMethodCounts") or []:
        name = str(m.get("authenticationMethod") or "").strip()
        n = m.get("userCount")
        if name and isinstance(n, int) and not isinstance(n, bool) and n > 0:
            counts.append((name, n))
    counts.sort(key=lambda kv: (-kv[1], kv[0]))
    # A name in the key ("...Passwordless") would make core redaction blank the count.
    out = [
        Evidence(key=f"method_{i}", value=f"{_cut(name, 60)}: {n}")
        for i, (name, n) in enumerate(counts, start=1)
    ]
    out.append(
        Evidence(key="method_counts_source", value="separate report; its totals can differ")
    )
    return out


def _mfa_row(u: dict[str, Any]) -> Finding:
    name = u.get("userPrincipalName") or u.get("id") or "unknown"
    admin = u.get("isAdmin") is True
    methods = [str(m) for m in (u.get("methodsRegistered") or []) if m]
    return Finding(
        source="entra",
        finding_type=FindingType.misconfig,
        severity=Severity.high if admin else Severity.medium,
        title=f"{'Administrator cannot' if admin else 'Cannot'} use MFA: {name}",
        entity=Entity(
            kind=EntityKind.user, id=str(u.get("id", "")), name=u.get("userPrincipalName")
        ),
        evidence=[
            Evidence(key="is_admin", value="true" if admin else "false"),
            Evidence(
                key="mfa_registered",
                value="true" if u.get("isMfaRegistered") is True else "false",
            ),
            Evidence(key="methods", value=", ".join(methods) or "none"),
            Evidence(key="user_type", value=str(u.get("userType") or "unknown")),
            Evidence(key="last_updated", value=str(u.get("lastUpdatedDateTime") or "")),
        ],
        recommended_action=RecommendedAction(
            summary="Have the account register a strong method (authenticator app, passkey "
            "or security key), then confirm a conditional access policy requires it."
        ),
        observed_at=u.get("lastUpdatedDateTime"),
    )


async def _mfa_rows(gc: GraphClient, scope: str, limit: int) -> list[Finding]:
    """Accounts that cannot use MFA: administrators, then (scope "all") other members.

    Each record is checked again here, so a filter the platform did not honour cannot
    list a capable account, a guest or the same account twice.
    """
    reads = [(_ADMINS_NOT_CAPABLE, True)]
    if scope == "all":
        reads.append((f"{_MEMBERS_NOT_CAPABLE} and isAdmin eq false", False))
    rows: list[Finding] = []
    seen: set[str] = set()
    for flt, admins in reads:
        room = limit - len(rows)
        if room <= 0:
            break
        page = await gc.get(
            _MFA_DETAILS,
            params={"$filter": flt, "$orderby": "userPrincipalName", "$top": room},
        )
        for u in page.get("value", []):
            key = str(u.get("id") or u.get("userPrincipalName") or "")
            if u.get("isMfaCapable") is not False or key in seen:
                continue
            if admins != (u.get("isAdmin") is True):
                continue
            if not admins and str(u.get("userType", "")).lower() != "member":
                continue
            seen.add(key)
            rows.append(_mfa_row(u))
            if len(rows) >= limit:
                break
    return rows


def _mfa_title(counts: dict[str, str]) -> str:
    def pair(done: str, total: str, text: str, missing: str) -> str:
        if _NOT_READ in (counts[done], counts[total]):
            return missing
        return text.format(counts[done], counts[total])

    members = pair("members_mfa_capable", "members_total",
                   "{} of {} members can use MFA", "member counts not read")
    admins = pair("admins_not_mfa_capable", "admins_total",
                  "{} of {} administrators cannot", "administrator counts not read")
    return f"MFA coverage: {members}; {admins}"


async def get_mfa_registration(
    gc: GraphClient, scope: str = "admins", limit: int = 25
) -> list[Finding]:
    limit = clamp_limit(limit)
    if scope not in _MFA_SCOPES:
        scope = "admins"
    counts: dict[str, str] = {}
    for key, flt in _MFA_COUNTS:
        try:
            counts[key] = await _mfa_count(gc, flt)
        except GraphError as e:
            if e.status == 403:
                denied = map_graph_error(
                    e, "entra", "AuditLog.Read.All", "MFA registration report"
                )
                if denied:
                    return [denied]
            counts[key] = _NOT_READ
    evidence = [Evidence(key=k, value=v) for k, v in counts.items()]
    evidence += await _mfa_method_evidence(gc)
    evidence.append(Evidence(key="not_counted", value="disabled accounts"))
    listed = True
    try:
        rows = await _mfa_rows(gc, scope, limit)
    except GraphError:
        # The counts stand; say the list was not read, so no rows is not read as "none".
        rows, listed = [], False
        evidence.append(Evidence(key="accounts_listed", value=_NOT_READ))
    head = summary_finding(
        "entra",
        _mfa_title(counts),
        evidence,
        "\"Can use MFA\" is the platform's MFA-capable measure: a strong method is "
        "registered and the account is allowed to use it. Guests are counted apart and "
        "never listed; their MFA usually lives in their home tenant. The method counts "
        "come from a separate report. Disabled accounts are not in any count.",
    )
    out = [head, *rows]
    total = counts["admins_not_mfa_capable" if scope == "admins" else "members_not_mfa_capable"]
    if listed and total.isdigit() and int(total) > len(rows):
        out.append(
            more_available_finding(
                "entra",
                shown=len(rows),
                total=int(total),
                hint="Raise limit (max 100) to list more accounts.",
            )
        )
    return out


# --- shared by the two log tools ------------------------------------------------

_SCAN_CAP = 1000  # records read from a log before the scan stops and says so
_MAX_HOURS = 720.0  # the logs' retention at this licence is 30 days
_FILTER_VALUE_MAX = 120
_LOG_PAGE_MAX = 50  # rows of a log on one page: 100 is past a small model's reach


def _window_hours(hours_back: object) -> float:
    """`hours_back` bounded to 1..720; anything that is not a number is 24."""
    try:
        hours = float(hours_back)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 24.0
    if hours != hours:  # NaN
        return 24.0
    return min(max(hours, 1.0), _MAX_HOURS)


def _since_iso(hours: float) -> str:
    return (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _counted(n: int, cut: bool) -> str:
    """A count over the records read: a minimum when the scan stopped at the cap."""
    return f"at least {n}" if cut else str(n)


def _filter_value(value: object) -> str:
    return str(value or "").strip()[:_FILTER_VALUE_MAX]


def _names_a_user(value: str) -> bool:
    return bool(_GUID.fullmatch(value)) or _is_sign_in_name(value)


class _UserRef(NamedTuple):
    """What /users said about a value: the caller decides what each outcome means."""

    outcome: str  # "found" | "not found" | "not permitted" | "failed"
    id: str = ""
    name: str = ""


async def _resolve_user(gc: GraphClient, value: str) -> _UserRef:
    """The object id and stored sign-in name for an object id or a sign-in name.

    As in get_user_risk: a name is only ever a $filter value, an id (a GUID) a path
    segment. The /users name filter ignores case, which the logs' own filters do not.
    """
    try:
        found: dict[str, Any] | None
        if _GUID.fullmatch(value):
            try:
                found = await gc.get(
                    f"/users/{value}", params={"$select": "id,userPrincipalName"}
                )
            except GraphError as e:
                if e.status != 404:
                    raise
                found = None
        else:
            page = await gc.get(
                "/users",
                params={
                    "$filter": f"userPrincipalName eq {odata_quote(value)}",
                    "$select": "id,userPrincipalName",
                    "$top": 1,
                },
            )
            values = page.get("value", [])
            found = values[0] if values else None
    except GraphError as e:
        return _UserRef("not permitted" if e.status == 403 else "failed")
    if not found:
        return _UserRef("not found")
    return _UserRef(
        "found", str(found.get("id") or ""), str(found.get("userPrincipalName") or "")
    )


def _filter_refused(e: GraphError, what: str) -> Finding | None:
    """A 400 on a log read is the platform refusing the filter, not an outage."""
    if e.status != 400:
        return None
    return Finding(
        source="entra",
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=f"The {what} refused this filter (HTTP 400)",
        evidence=[Evidence(key=PART_KEY, value="summary"), Evidence(key="read", value="refused")],
        recommended_action=RecommendedAction(
            summary="Nothing was read. Ask again with fewer filters, then narrow from "
            "the rows returned."
        ),
    )


_NO_USER_HINT = (
    "A sign-in name or an object id must be a user's. Check the spelling; "
    "name an application, group, role or policy by its display name."
)


def _no_such_user(value: str, hint: str = _NO_USER_HINT) -> Finding:
    return Finding(
        source="entra",
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=f"No Entra user {_shown(value)}",
        evidence=[
            Evidence(key=PART_KEY, value="summary"),
            Evidence(key="user_lookup", value="not found"),
        ],
        recommended_action=RecommendedAction(summary=hint),
    )


# --- directory changes ----------------------------------------------------------

_AUDITS = "/auditLogs/directoryAudits"
# The platform's category strings are exact and case-sensitive.
_CHANGE_CATEGORIES: dict[str, tuple[str, ...]] = {
    "roles": ("RoleManagement", "ResourceManagement"),
    "applications": ("ApplicationManagement",),
    "users": ("UserManagement",),
    "groups": ("GroupManagement",),
    "policy": ("Policy",),
}
_TARGET_KINDS = {
    "user": EntityKind.user,
    "serviceprincipal": EntityKind.service_principal,
    "application": EntityKind.app,
    "role": EntityKind.role,
    "policy": EntityKind.policy,
    "device": EntityKind.device,
}
# Operations that matter most in an intrusion, as _op_key() writes them: the names are
# the platform's own (Microsoft's audit-activity reference). Set with the operator,
# 2026-12-19. "Change user password" is left out on purpose: it is a user changing
# their own password, and it would swamp the count.
_SENSITIVE_OPERATIONS = frozenset({
    "add member to role",
    "add eligible member to role",
    "add member to role in pim completed (permanent)",
    "remove member from role",
    "remove eligible member from role",
    "remove member from role in pim completed (permanent)",
    "add service principal credentials",
    "update application - certificates and secrets management",
    "consent to application",
    "add delegated permission grant",
    "add app role assignment to service principal",
    "add owner to application",
    "add owner to service principal",
    "add policy",
    "update policy",
    "delete policy",
    "add conditional access policy",
    "update conditional access policy",
    "delete conditional access policy",
    "add unverified domain",
    "set domain authentication",
    "set federation settings on domain",
    "admin registered security info",
    "admin updated security info",
    "user deleted security info",
    "reset user password",
    "disable account",
    "update device local administrator password",
})
# Two more are sensitive only in part, and are counted under their own line:
# "Update application" when its redirect URIs change (the log names that property
# AppAddress), and "Add member to group" when the group can hold a directory role.
_REDIRECT_URIS = "Update application (redirect URIs)"
_ROLE_GROUP_ADD = "Add member to group (role-assignable)"
_VALUES_WITHHELD = "values withheld"
# Services that log under the Policy category without changing a policy.
_NOT_POLICY_CHANGES = frozenset({"access reviews", "terms of use"})


def _op_key(operation: object) -> str:
    """An operation name for matching: the platform's own names carry an en dash and a
    trailing space."""
    text = str(operation or "").replace("\u2013", "-").replace("\u2014", "-")
    return " ".join(text.split()).casefold()


def _category_clause(category: str) -> str:
    names = _CHANGE_CATEGORIES.get(category, ())
    clause = " or ".join(f"category eq {odata_quote(n)}" for n in names)
    return f"({clause})" if len(names) > 1 else clause


def _in_category(category: str, record: dict[str, Any]) -> bool:
    names = _CHANGE_CATEGORIES.get(category)
    if names is None:
        return True
    found = str(record.get("category") or "")
    service = str(record.get("loggedByService") or "")
    if found not in names:
        return False
    if category == "roles" and found == "ResourceManagement":
        return service == "PIM"  # role activations; the rest is Azure resource traffic
    if category == "policy":
        # Conditional access edits are logged by their own service, so name what to
        # drop: reviews and terms-of-use acceptances are traffic, not policy changes.
        return service.casefold() not in _NOT_POLICY_CHANGES
    return True


def _change_actor(record: dict[str, Any]) -> tuple[str, str]:
    """(who made the change, their address or "")."""
    by = record.get("initiatedBy") or {}
    user, app = by.get("user") or {}, by.get("app") or {}
    if user:
        label = user.get("userPrincipalName") or user.get("displayName") or user.get("id")
        return str(label or "unknown user"), str(user.get("ipAddress") or "")
    if app:
        label = (
            app.get("displayName") or app.get("servicePrincipalName")
            or app.get("servicePrincipalId")
        )
        return str(label or "unknown application"), ""
    return "unknown", ""


def _by_user(record: dict[str, Any], wanted: set[str]) -> bool:
    """Made by this user, or (for an object id that is not a user's) this application."""
    by = record.get("initiatedBy") or {}
    user, app = by.get("user") or {}, by.get("app") or {}
    found = {str(user.get(k) or "").casefold() for k in ("id", "userPrincipalName")}
    found |= {str(app.get(k) or "").casefold() for k in ("servicePrincipalId", "appId")}
    return bool((found - {""}) & wanted)


def _by_app(record: dict[str, Any], name: str) -> bool:
    app = (record.get("initiatedBy") or {}).get("app") or {}
    return str(app.get("displayName") or "").casefold() == name.casefold()


def _targets(record: dict[str, Any]) -> list[dict[str, Any]]:
    return [t for t in (record.get("targetResources") or []) if isinstance(t, dict)]


def _on_target(record: dict[str, Any], wanted: set[str]) -> bool:
    return any(
        str(t.get(k) or "").casefold() in wanted
        for t in _targets(record)
        for k in ("id", "userPrincipalName", "displayName")
    )


def _cut(value: object, size: int = 200) -> str:
    return str("" if value is None else value)[:size]


async def _role_assignable_groups(gc: GraphClient) -> set[str] | None:
    """Object ids of the groups that can hold a directory role; None when not read."""
    try:
        groups = await gc.get_all(
            "/groups",
            params={"$filter": "isAssignableToRole eq true", "$select": "id", "$top": 999},
        )
    except GraphError:
        return None
    return {str(g.get("id") or "").casefold() for g in groups} - {""}


def _sensitive_label(record: dict[str, Any], role_groups: set[str] | None) -> str | None:
    """The summary line a record counts under when it is a sensitive operation."""
    written = " ".join(str(record.get("activityDisplayName") or "").split())
    key = _op_key(written)
    if key in _SENSITIVE_OPERATIONS:
        return written
    targets = _targets(record)
    if key == "update application" and any(
        str(m.get("displayName") or "").casefold() == "appaddress"
        for t in targets
        for m in (t.get("modifiedProperties") or [])
        if isinstance(m, dict)
    ):
        return _REDIRECT_URIS
    if key == "add member to group" and role_groups and any(
        str(t.get("id") or "").casefold() in role_groups for t in targets
    ):
        return _ROLE_GROUP_ADD
    return None


def _change_finding(record: dict[str, Any], sensitive: bool) -> Finding:
    operation = " ".join(str(record.get("activityDisplayName") or "change").split())
    actor, address = _change_actor(record)
    targets = _targets(record)
    first = targets[0] if targets else {}
    target = first.get("userPrincipalName") or first.get("displayName") or first.get("id")
    kind = _TARGET_KINDS.get(str(first.get("type") or "").lower())
    evidence = [
        Evidence(key="time", value=str(record.get("activityDateTime") or "")),
        Evidence(key="operation", value=operation),
        Evidence(key="category", value=str(record.get("category") or "")),
        Evidence(key="result", value=str(record.get("result") or "")),
    ]
    if record.get("resultReason"):
        evidence.append(Evidence(key="result_reason", value=_cut(record["resultReason"])))
    evidence.append(Evidence(key="actor", value=actor))
    if address:
        evidence.append(Evidence(key="actor_address", value=address))
    evidence.append(Evidence(key="target", value=str(target or "none")))
    evidence.append(Evidence(key="target_type", value=str(first.get("type") or "none")))
    changed = [m for m in (first.get("modifiedProperties") or []) if isinstance(m, dict)]
    # The log's old and new values go to the model as written, with two exceptions
    # where a value could be a credential: any password operation, and a property
    # whose name core redaction would treat as a secret's.
    password_operation = "password" in _op_key(operation)
    for n, m in enumerate(changed[:3], start=1):
        name = _cut(m.get("displayName"), 80)
        if password_operation or names_secret(name):
            shown = _VALUES_WITHHELD
        else:
            shown = f"{_cut(m.get('oldValue'))} -> {_cut(m.get('newValue'))}"
        evidence.append(Evidence(key=f"changed_{n}", value=f"{name}: {shown}"))
    if len(changed) > 3:
        evidence.append(Evidence(key="changes_omitted", value=str(len(changed) - 3)))
    return Finding(
        source="entra",
        finding_type=FindingType.hunt_result,
        severity=Severity.medium if sensitive else Severity.info,
        title=f"{operation[:80]} by {actor[:80]}",
        entity=(
            Entity(
                kind=kind,
                id=str(first.get("id") or ""),
                name=str(target) if target else None,
            )
            if kind
            else None
        ),
        evidence=evidence,
        recommended_action=(
            RecommendedAction(
                summary="Confirm this change was expected: who asked for it, and whether "
                "the actor's sign-ins around this time look normal."
            )
            if sensitive
            else None
        ),
        observed_at=record.get("activityDateTime"),
    )


async def list_directory_changes(
    gc: GraphClient,
    category: str = "all",
    actor: str = "",
    target: str = "",
    hours_back: float = 24,
    limit: int = 25,
) -> list[Finding]:
    limit = min(clamp_limit(limit), _LOG_PAGE_MAX)
    hours = _window_hours(hours_back)
    actor, target = _filter_value(actor), _filter_value(target)
    clauses = [f"activityDateTime ge {_since_iso(hours)}"]
    if category in _CHANGE_CATEGORIES:
        clauses.append(_category_clause(category))
    # The platform's name filters match the exact spelling, case included (live check,
    # 2026-12-19). They are tried first because they reach past the scan cap; when they
    # keep nothing, the window is read again without them and matched here.
    name_clauses: list[str] = []
    notes: list[Evidence] = []

    # Who made the change. The platform accepts a filter on the initiating user and does
    # not apply it, so a user is matched here, over the records read. An account /users
    # no longer knows (deleted) is matched as typed: the log keeps what it did.
    actor_ids: set[str] = set()
    hints: list[str] = []
    if actor and _names_a_user(actor):
        ref = await _resolve_user(gc, actor)
        actor_ids = {v.casefold() for v in (actor, ref.id, ref.name) if v}
        notes.append(Evidence(key="actor_match", value="scanned records only"))
        if ref.outcome != "found":
            notes.append(Evidence(key="actor_lookup", value=ref.outcome))
        if ref.outcome == "not found":
            hints.append(
                "No user has the actor's sign-in name or object id now, so it was "
                "matched as typed: check the spelling."
            )
    elif actor:
        name_clauses.append(f"initiatedBy/app/displayName eq {odata_quote(actor)}")
        hints.append(
            "actor was read as an application's name. For a person, give their "
            "sign-in name (name@domain) or object id."
        )

    # What was changed. A user is filtered on its stored sign-in name; an object id that
    # is not a user's (a group, an application) is matched over the records read.
    target_ids: set[str] = set()
    target_scanned_only = False
    if target:
        target_ids = {target.casefold()}
        if _names_a_user(target):
            ref = await _resolve_user(gc, target)
            target_ids |= {v.casefold() for v in (ref.id, ref.name) if v}
            if ref.outcome != "found":
                notes.append(Evidence(key="target_lookup", value=ref.outcome))
            name = ref.name or (target if _is_sign_in_name(target) else "")
            if name:
                name_clauses.append(
                    f"targetResources/any(t: t/userPrincipalName eq {odata_quote(name)})"
                )
            else:
                target_scanned_only = True
        else:
            name_clauses.append(
                f"targetResources/any(t: t/displayName eq {odata_quote(target)})"
            )

    async def scan(with_names: bool) -> tuple[list[dict[str, Any]], bool]:
        """One read of the window, and what passes every filter checked again here: a
        record the platform should not have returned is dropped."""
        flt = " and ".join(clauses + (name_clauses if with_names else []))
        scanned, cut = await gc.get_up_to(
            _AUDITS, {"$filter": flt, "$top": _SCAN_CAP}, cap=_SCAN_CAP
        )
        return [
            r for r in scanned
            if _in_category(category, r)
            and (not actor_ids or _by_user(r, actor_ids))
            and (not actor or actor_ids or _by_app(r, actor))
            and (not target_ids or _on_target(r, target_ids))
        ], cut

    try:
        kept, more = await scan(with_names=True)
        names_scanned_only = bool(name_clauses) and not kept
        if names_scanned_only:
            kept, more = await scan(with_names=False)
    except GraphError as e:
        finding = map_graph_error(
            e, "entra", "AuditLog.Read.All", "directory audit log"
        ) or _filter_refused(e, "directory audit log")
        if finding:
            return [finding]
        raise
    if actor and not actor_ids:
        notes.append(Evidence(
            key="actor_match",
            value="application name" + (", scanned records only" if names_scanned_only else ""),
        ))
    if target and (target_scanned_only or names_scanned_only):
        notes.append(Evidence(key="target_match", value="scanned records only"))
    role_groups: set[str] | None = set()
    if any(_op_key(r.get("activityDisplayName")) == "add member to group" for r in kept):
        role_groups = await _role_assignable_groups(gc)
        if role_groups is None:
            notes.append(Evidence(key="role_assignable_groups", value=_NOT_READ))
    labelled = [(r, _sensitive_label(r, role_groups)) for r in kept]
    labelled.sort(key=lambda rl: str(rl[0].get("activityDateTime") or ""), reverse=True)
    labelled.sort(key=lambda rl: rl[1] is None)
    kept = [r for r, _ in labelled]

    sensitive: Counter[str] = Counter()
    shown_as: dict[str, str] = {}  # the operation as the platform writes it
    for _, label in labelled:
        if label:
            key = _op_key(label)
            sensitive[key] += 1
            shown_as.setdefault(key, label)
    categories = Counter(str(r.get("category") or "unknown") for r in kept)
    read = _counted(len(kept), more)
    sensitive_total = _counted(sum(sensitive.values()), more)
    failed = sum(str(r.get("result") or "").lower() in ("failure", "timeout") for r in kept)
    evidence = [
        Evidence(key="changes_read", value=read),
        Evidence(key="scan_complete", value="no" if more else "yes"),
        Evidence(key="window_hours", value=f"{hours:g}"),
        Evidence(key="failed", value=_counted(failed, more)),
        Evidence(
            key="distinct_actors",
            value=_counted(len({_change_actor(r)[0] for r in kept}), more),
        ),
        Evidence(key="sensitive_total", value=sensitive_total),
        # Numbered keys, with the name in the value: an operation or category name in
        # a key ("...password", "Authorization...") makes core redaction blank the count.
        *(
            Evidence(
                key=f"sensitive_{i}",
                value=f"{_cut(shown_as[key], 80)}: {_counted(n, more)}",
            )
            for i, (key, n) in enumerate(
                sorted(sensitive.items(), key=lambda kv: (-kv[1], kv[0])), start=1
            )
        ),
        *(
            Evidence(key=f"category_{i}", value=f"{_cut(name, 60)}: {_counted(n, more)}")
            for i, (name, n) in enumerate(
                sorted(categories.items(), key=lambda kv: (-kv[1], kv[0])), start=1
            )
        ),
        *notes,
    ]
    cut_hint = (
        f"The scan stopped at the newest {_SCAN_CAP} records of the window, so every "
        "count is a minimum. Narrow hours_back or add a category, actor or target."
    )
    if not kept:
        by_app = f" by an application named {_shown(actor)}" if actor and not actor_ids else ""
        title = (
            f"No matching directory changes{by_app} in the newest {_SCAN_CAP} records "
            f"of the last {hours:g} hours"
            if more
            else f"No directory changes found{by_app or ' for this filter'} in the last "
            f"{hours:g} hours"
        )
        return [summary_finding(
            "entra", title, evidence, " ".join(([cut_hint] if more else []) + hints)
        )]
    head = summary_finding(
        "entra",
        f"Directory changes: {read} in the last {hours:g} hours, {sensitive_total} sensitive",
        evidence,
        cut_hint if more else "Sensitive operations are listed first, then newest first.",
    )
    rows = [_change_finding(r, label is not None) for r, label in labelled[:limit]]
    out = [head, *rows]
    if len(kept) > len(rows) or more:
        out.append(
            more_available_finding(
                "entra",
                shown=len(rows),
                total=None if more else len(kept),
                hint=(
                    f"{read} changes match; the scan stopped at {_SCAN_CAP} records. "
                    "Narrow hours_back or add a category, actor or target."
                    if more
                    else f"Raise limit (max {_LOG_PAGE_MAX}), or narrow by category, "
                    "actor or target."
                ),
            )
        )
    return out


# --- sign-ins -------------------------------------------------------------------
#
# Beta: v1.0 returns interactive sign-ins only and cannot say whether MFA was required.
# The log's filter on a sign-in name is case-sensitive (a differently-cased name returns
# nothing, status 200), so a name is resolved to an object id and the log is only ever
# filtered on userId.

_SIGN_INS = "https://graph.microsoft.com/beta/auditLogs/signIns"
_SIGN_IN_FIELDS = (
    "createdDateTime", "userPrincipalName", "userId", "appDisplayName",
    "resourceDisplayName", "ipAddress", "location", "status", "clientAppUsed",
    "conditionalAccessStatus", "deviceDetail", "riskLevelDuringSignIn",
    "authenticationRequirement", "signInEventTypes",
)
_SIGN_IN_KINDS = {"interactive": "interactiveUser", "non_interactive": "nonInteractiveUser"}
_KIND_TEXT = {"interactive": "interactive", "non_interactive": "non-interactive"}
_MODERN_CLIENTS = frozenset({"browser", "mobile apps and desktop clients"})
_NO_RISK = frozenset({"", "none", "hidden"})


def _canonical_ip(value: object) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value or "").strip()))
    except ValueError:
        return None


def _error_code(record: dict[str, Any]) -> int | None:
    code = (record.get("status") or {}).get("errorCode")
    return code if isinstance(code, int) and not isinstance(code, bool) else None


def _sign_in_matches(
    record: dict[str, Any], event_type: str, user_id: str, address: str, outcome: str
) -> bool:
    """Every clause sent to the platform, checked again on the record."""
    if event_type not in (record.get("signInEventTypes") or []):
        return False
    if user_id and str(record.get("userId") or "").casefold() != user_id.casefold():
        return False
    if address and _canonical_ip(record.get("ipAddress")) != address:
        return False
    code = _error_code(record)
    if outcome == "failed":
        return code is not None and code != 0
    if outcome == "succeeded":
        return code == 0
    return True


def _tri(value: object) -> str:
    return "true" if value is True else "false" if value is False else "unknown"


def _or_unknown(value: object) -> str:
    return str(value or "unknown")


def _sign_in_finding(record: dict[str, Any]) -> Finding:
    name = str(record.get("userPrincipalName") or record.get("userId") or "unknown user")
    location = record.get("location") or {}
    device = record.get("deviceDetail") or {}
    country = str(location.get("countryOrRegion") or "")
    code = _error_code(record)
    outcome = "unknown" if code is None else "succeeded" if code == 0 else "failed"
    risk = str(record.get("riskLevelDuringSignIn") or "none")
    evidence = [
        Evidence(key="time", value=str(record.get("createdDateTime") or "")),
        Evidence(key="application", value=_or_unknown(record.get("appDisplayName"))),
        Evidence(key="resource", value=_or_unknown(record.get("resourceDisplayName"))),
        Evidence(key="address", value=_or_unknown(record.get("ipAddress"))),
        Evidence(key="city", value=_or_unknown(location.get("city"))),
        Evidence(key="country", value=country or "unknown"),
        Evidence(key="outcome", value=outcome),
    ]
    if outcome == "failed":
        evidence.append(Evidence(key="error_code", value=str(code)))
        reason = (record.get("status") or {}).get("failureReason")
        if reason:
            evidence.append(Evidence(key="failure_reason", value=_cut(reason)))
    evidence += [
        Evidence(key="client", value=_or_unknown(record.get("clientAppUsed"))),
        Evidence(
            key="conditional_access", value=_or_unknown(record.get("conditionalAccessStatus"))
        ),
        Evidence(key="device_compliant", value=_tri(device.get("isCompliant"))),
        Evidence(key="device_managed", value=_tri(device.get("isManaged"))),
        Evidence(key="risk_level", value=risk),
        Evidence(
            key="authentication_requirement",
            value=_or_unknown(record.get("authenticationRequirement")),
        ),
    ]
    return Finding(
        source="entra",
        finding_type=FindingType.hunt_result,
        # The platform's own risk level for this sign-in, and nothing else: not the
        # outcome, not the country.
        severity=_risk(risk),
        title=f"Sign-in {outcome}: {_shown(name)} from {country or 'unknown location'}",
        entity=Entity(
            kind=EntityKind.user,
            id=str(record.get("userId") or ""),
            name=record.get("userPrincipalName"),
        ),
        evidence=evidence,
        observed_at=record.get("createdDateTime"),
    )


async def list_sign_ins(
    gc: GraphClient,
    user: str = "",
    ip_address: str = "",
    outcome: str = "all",
    kind: str = "interactive",
    hours_back: float = 24,
    limit: int = 25,
) -> list[Finding]:
    limit = min(clamp_limit(limit), _LOG_PAGE_MAX)
    hours = _window_hours(hours_back)
    if kind not in _SIGN_IN_KINDS:
        kind = "interactive"
    if outcome not in ("failed", "succeeded"):
        outcome = "all"
    user = str(user or "").strip()
    typed_address = str(ip_address or "").strip()

    # Validate before any call: a value that cannot be looked up costs nothing.
    if user and not _names_a_user(user):
        return [
            _posture(
                f"Cannot look up '{_shown(user)}': give a sign-in name (name@domain) "
                "or an object id",
                [],
            )
        ]
    address = ""
    if typed_address:
        canonical = _canonical_ip(typed_address)
        if canonical is None:
            return [_posture(f"Cannot look up '{_shown(typed_address)}': not an IP address", [])]
        address = canonical

    user_id, user_label = "", ""
    if user and _GUID.fullmatch(user):
        # Object ids are stored in lower case and the log's string filters match case.
        user_id = user_label = user.lower()
    elif user:
        ref = await _resolve_user(gc, user)
        if ref.outcome == "not found":
            return [_no_such_user(
                user,
                "No user has this sign-in name now, so no sign-ins were read. Check the "
                "spelling. A deleted account, or a guest named by an outside address, "
                "is read by its object id: take it from a sign-in or change row.",
            )]
        if ref.outcome != "found" or not ref.id:
            # Never fall back to filtering the log on the name: that filter is
            # case-sensitive and would read as "no sign-ins".
            return [
                _posture(
                    f"Could not resolve {_shown(user)} to an account, so its sign-ins "
                    "were not read",
                    [Evidence(
                        key="user_lookup",
                        value=ref.outcome if ref.outcome != "found" else "failed",
                    )],
                    Entity(kind=EntityKind.user, id="", name=user),
                )
            ]
        user_id, user_label = ref.id, ref.name or user

    event_type = _SIGN_IN_KINDS[kind]
    clauses = [
        f"createdDateTime ge {_since_iso(hours)}",
        f"signInEventTypes/any(t: t eq {odata_quote(event_type)})",
    ]
    if user_id:
        clauses.append(f"userId eq {odata_quote(user_id)}")
    if address:
        clauses.append(f"ipAddress eq {odata_quote(address)}")
    if outcome != "all":
        clauses.append(f"status/errorCode {'ne' if outcome == 'failed' else 'eq'} 0")

    try:
        scanned, more = await gc.get_up_to(
            _SIGN_INS,
            {
                "$filter": " and ".join(clauses),
                "$top": _SCAN_CAP,
                "$select": ",".join(_SIGN_IN_FIELDS),
            },
            cap=_SCAN_CAP,
        )
    except GraphError as e:
        finding = map_graph_error(
            e, "entra", "AuditLog.Read.All", "Entra sign-in log"
        ) or _filter_refused(e, "Entra sign-in log")
        if finding is None:
            raise
        if e.status == 403 and finding.recommended_action:
            action = finding.recommended_action
            finding = finding.model_copy(update={"recommended_action": action.model_copy(
                update={"summary": f"{action.summary} The sign-in log also needs an "
                        "Entra ID P1 licence."}
            )})
        return [finding]

    kept = [r for r in scanned if _sign_in_matches(r, event_type, user_id, address, outcome)]
    kept.sort(key=lambda r: str(r.get("createdDateTime") or ""), reverse=True)
    codes = [_error_code(r) for r in kept]
    failed = sum(c is not None and c != 0 for c in codes)
    by_code = Counter(c for c in codes if c is not None and c != 0).most_common()
    by_code.sort(key=lambda kv: (-kv[1], kv[0]))
    countries = {str((r.get("location") or {}).get("countryOrRegion") or "") for r in kept}
    other = "non_interactive" if kind == "interactive" else "interactive"
    read = _counted(len(kept), more)

    evidence = [
        Evidence(key="sign_ins_read", value=read),
        Evidence(key="scan_complete", value="no" if more else "yes"),
        Evidence(key="window_hours", value=f"{hours:g}"),
        Evidence(key="kind", value=kind),
        Evidence(key="not_counted", value=f"{_KIND_TEXT[other]} sign-ins"),
        Evidence(key="failed", value=_counted(failed, more)),
        *(
            [Evidence(
                key="failed_codes",
                value="; ".join(f"{code}: {_counted(n, more)}" for code, n in by_code[:5])
                + (f"; and {len(by_code) - 5} more codes" if len(by_code) > 5 else ""),
            )]
            if by_code
            else []
        ),
        Evidence(key="succeeded", value=_counted(sum(c == 0 for c in codes), more)),
        Evidence(
            key="distinct_users",
            value=_counted(len({
                str(r.get("userId") or r.get("userPrincipalName") or "") for r in kept
            }), more),
        ),
        Evidence(
            key="distinct_addresses",
            value=_counted(len({str(r.get("ipAddress") or "") for r in kept}), more),
        ),
        Evidence(key="distinct_countries", value=_counted(len(countries - {""}), more)),
        Evidence(
            key="risky",
            value=_counted(sum(
                str(r.get("riskLevelDuringSignIn") or "").lower() not in _NO_RISK for r in kept
            ), more),
        ),
        Evidence(
            key="mfa_required",
            value=_counted(sum(
                r.get("authenticationRequirement") == "multiFactorAuthentication" for r in kept
            ), more),
        ),
        Evidence(
            key="legacy_client",
            value=_counted(sum(
                bool(r.get("clientAppUsed"))
                and str(r.get("clientAppUsed")).casefold() not in _MODERN_CLIENTS
                for r in kept
            ), more),
        ),
    ]
    if len(scanned) > len(kept):
        # The platform applies every filter sent, so this should be zero: say when not.
        evidence.append(
            Evidence(key="not_matching_dropped", value=str(len(scanned) - len(kept)))
        )
    cut_hint = (
        f"The scan stopped at the newest {_SCAN_CAP} sign-ins of the window, so every "
        "count is a minimum. Narrow hours_back or add a user, ip_address or outcome."
    )
    kind_text = _KIND_TEXT[kind]
    failed_hint = (
        " failed counts every sign-in whose error code is not 0, which includes "
        "interrupted prompts such as an MFA challenge: failed_codes lists the "
        "commonest codes."
        if failed
        else ""
    )
    if not kept:
        what = {"failed": "failed ", "succeeded": "successful "}.get(outcome, "") + kind_text
        where = (f" for {_shown(user_label)}" if user_label else "") + (
            f" from {address}" if address else ""
        )
        if scanned:
            # Every record the platform returned failed the re-check: a field it reads
            # may be gone from this (beta) log. That is "not confirmed", never "none".
            return [summary_finding(
                "entra",
                f"Sign-ins not confirmed{where}: {len(scanned)} records came back and "
                "none passed the tool's own check of the filters",
                evidence,
                "Treat this as not read, not as no sign-ins: a field the check reads "
                "may be missing from the log's records.",
            )]
        title = (
            f"No matching {what} sign-ins{where} in the newest {_SCAN_CAP} records of the "
            f"last {hours:g} hours."
            if more
            else f"No {what} sign-ins found{where} in the last {hours:g} hours."
        )
        if user_label:
            title += " This does not show the account is unused."
        return [summary_finding("entra", title, evidence, cut_hint if more else "")]
    head = summary_finding(
        "entra",
        f"Sign-ins: {read} {kind_text} in the last {hours:g} hours, "
        f"{_counted(failed, more)} failed",
        evidence,
        (cut_hint if more else (
            f"Covers {kind_text} sign-ins only; ask again with the other kind for the "
            "rest. Severity is the platform's own risk level for each sign-in."
        )) + failed_hint,
    )
    rows = [_sign_in_finding(r) for r in kept[:limit]]
    out = [head, *rows]
    if len(kept) > len(rows) or more:
        out.append(
            more_available_finding(
                "entra",
                shown=len(rows),
                total=None if more else len(kept),
                hint=(
                    f"{read} sign-ins match; the scan stopped at {_SCAN_CAP} records. "
                    "Narrow hours_back or add a user, ip_address or outcome."
                    if more
                    else f"Raise limit (max {_LOG_PAGE_MAX}), or narrow by user, "
                    "ip_address or outcome."
                ),
            )
        )
    return out
