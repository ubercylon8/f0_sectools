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
from f0_sectools_core.paging import PART_KEY, clamp_limit, more_available_finding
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


async def list_conditional_access_policies(gc: GraphClient) -> list[Finding]:
    try:
        raw = await gc.get_all("/identity/conditionalAccess/policies")
    except GraphError as e:
        finding = map_graph_error(e, "entra", "Policy.Read.All", "conditional access policies")
        if finding:
            return [finding]
        raise
    out: list[Finding] = []
    for p in raw:
        state = str(p.get("state", "")).lower()
        if state == "disabled":
            sev = Severity.medium
            note = "Policy is DISABLED — confirm this is intentional."
        elif state == "enabledforreportingbutnotenforced":
            sev = Severity.low
            note = "Policy is report-only — not enforced."
        else:
            sev = Severity.info
            note = "Policy is enabled."
        out.append(
            Finding(
                source="entra",
                finding_type=FindingType.misconfig if sev != Severity.info else FindingType.posture,
                severity=sev,
                title=f"CA policy: {p.get('displayName', 'policy')} [{state or 'unknown'}]",
                entity=Entity(
                    kind=EntityKind.policy, id=str(p.get("id", "")), name=p.get("displayName")
                ),
                evidence=[Evidence(key="state", value=state or "unknown")],
                recommended_action=RecommendedAction(summary=note),
            )
        )
    return out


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
    for a in raw:
        role = role_names.get(a.get("roleDefinitionId"), "directory role")
        principal = a.get("principal") or {}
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
                title=f"{role} assigned to {who}",
                entity=Entity(kind=EntityKind.user, id=str(principal.get("id", "")), name=who),
                evidence=[Evidence(key="role", value=str(role))],
                recommended_action=RecommendedAction(
                    summary="Confirm this assignment is required; prefer PIM eligibility."
                ),
            )
        )
    # Critical roles first, then cap output to keep payloads small-model-safe:
    # a tenant's full assignment set can be hundreds of findings (>100 KB), past a
    # small model's runtime output cap, which silently truncates it. Return one
    # bounded page + a "more available" note, like the other Entra read tools.
    out.sort(key=lambda f: 0 if f.severity == Severity.high else 1)
    has_more = len(out) > limit
    out = out[:limit]
    if has_more:
        out.append(more_available_finding("entra", shown=len(out)))
    return out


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


async def get_user_risk(gc: GraphClient, user: str) -> list[Finding]:
    user = (user or "").strip()
    is_id = bool(_GUID.fullmatch(user))
    if not is_id and not ("@" in user and not any(c.isspace() or c == "\\" for c in user)):
        shown = user if len(user) <= 80 else user[:80]
        return [
            _posture(
                f"Cannot look up '{shown}': give a sign-in name (name@domain) or an object id",
                [],
            )
        ]

    # 1. The risk record. A name is only ever a $filter value, never a path segment.
    try:
        if is_id:
            try:
                record: dict[str, Any] | None = await gc.get(
                    f"/identityProtection/riskyUsers/{user}"
                )
            except GraphError as e:
                if e.status != 404:
                    raise
                record = None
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
        name = record.get("userPrincipalName") or user
        record_id = str(record.get("id") or (user if is_id else ""))
        entity = Entity(kind=EntityKind.user, id=record_id, name=name)
        state = str(record.get("riskState", ""))
        updated = str(record.get("riskLastUpdatedDateTime", ""))
        if state.lower() in _AT_RISK_STATES:
            level = str(record.get("riskLevel", "none"))
            rows, count = await _detections_for(gc, record_id) if record_id else ([], "not read")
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
                recommended_action=RecommendedAction(
                    summary="Review sign-in risk; consider risk-based CA or a password reset."
                ),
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
        if e.status != 403:
            raise
        return [
            _posture(
                f"No risk record for {user}; could not confirm the user exists",
                [
                    Evidence(key="risk_state", value="none"),
                    Evidence(key="user_lookup", value="not permitted"),
                ],
                Entity(
                    kind=EntityKind.user, id=user if is_id else "", name=None if is_id else user
                ),
            )
        ]
    if found is None:
        return [_posture(f"No Entra user {user}", [Evidence(key="user_lookup", value="not found")])]
    name = found.get("userPrincipalName") or user
    return [
        _posture(
            f"No active risk: {name}",
            [Evidence(key="risk_state", value="none")],
            Entity(kind=EntityKind.user, id=str(found.get("id") or ""), name=name),
        )
    ]
