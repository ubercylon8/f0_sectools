"""Microsoft Entra ID read tools -> findings.

Read-only. Every tool catches a Graph 403 and returns a posture finding naming
the missing permission (or required license), so a partially-configured tenant
still produces actionable guidance instead of failing.
"""
from __future__ import annotations

import re
from typing import Any

from f0_sectools_core.auth.graph import GraphClient, GraphError, odata_quote
from f0_sectools_core.graph_errors import map_graph_error
from f0_sectools_core.paging import (
    PART_KEY,
    clamp_limit,
    more_available_finding,
    summary_finding,
)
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
    rows = out[:limit]
    result = [_ca_summary(counts), *rows]
    if len(out) > limit:
        result.append(more_available_finding("entra", shown=len(rows), total=len(out)))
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
    out: list[Evidence] = []
    for m in report.get("userRegistrationMethodCounts") or []:
        name = re.sub(r"[^A-Za-z0-9]+", "_", str(m.get("authenticationMethod") or ""))
        n = m.get("userCount")
        if name and isinstance(n, int) and not isinstance(n, bool) and n > 0:
            out.append(Evidence(key=f"method_{name}", value=str(n)))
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
