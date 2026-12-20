"""Microsoft Defender XDR read tools -> findings.

Read-only. Every tool catches a Graph 403 and returns a posture finding naming
the missing permission, so a partially-licensed/partially-consented tenant still
produces actionable guidance instead of failing.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any

import httpx
from f0_sectools_core.auth.graph import GraphClient, GraphError
from f0_sectools_core.gating.actions import GatedAction, GateDenied
from f0_sectools_core.gating.cloud import cloud_refusal
from f0_sectools_core.graph_errors import map_graph_error
from f0_sectools_core.paging import clamp_limit, more_available_finding, summary_finding
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Reference,
    Severity,
)

# Graph severity strings -> our Severity.
_SEV = {
    "unknown": Severity.info,
    "informational": Severity.info,
    "low": Severity.low,
    "medium": Severity.medium,
    "high": Severity.high,
}

# Ordering used by severity_min filters.
_RANK = {
    Severity.info: 0,
    Severity.low: 1,
    Severity.medium: 2,
    Severity.high: 3,
    Severity.critical: 4,
}

# `severity_min` is OUR vocabulary, not Graph's, so it needs its own ranks. It
# used to be resolved through _SEV, which has no "info" and no "critical" key —
# both silently fell back to medium, so severity_min="critical" returned medium
# and high items and severity_min="info" dropped the low/info ones it asked for.
_MIN_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Graph severity values at or above each floor, for a server-side $filter.
# Graph has no "critical": ours is DERIVED below (a high incident correlating
# many alerts), so it stays a client-side refinement of "high" and is never a
# filter value. An empty tuple means "everything qualifies" -> emit no clause.
_SEV_AT_OR_ABOVE: dict[str, tuple[str, ...]] = {
    "info": (),
    "low": ("low", "medium", "high"),
    "medium": ("medium", "high"),
    "high": ("high",),
    "critical": ("high",),
}

# Closed states, excluded unless the caller asks for state="all". Written as
# exclusions rather than an allow-list of open states: `ne` is honoured (verified
# live) and an allow-list would silently drop a genuinely-open state we did not
# think to enumerate — `awaitingAction` is a valid incident status.
#
# The two endpoints do NOT share a status vocabulary. Verified live:
# `status eq 'active'` against alerts_v2 is HTTP 400 ("not a valid enumeration
# type constant"), and `awaitingAction` is valid on incidents but not on alerts.
# One shared constant would break one of the two tools.
_INCIDENT_CLOSED = ("resolved", "redirected")  # redirected = merged into another incident
_ALERT_CLOSED = ("resolved",)

# "open" rather than "active": Graph's literal `active` status is narrower than
# what these tools return (an `awaitingAction` or `inProgress` incident is open
# but not active), and naming the argument after a status value it does not
# match is the kind of contract-vs-behaviour gap this module was fixed for.
_STATES = ("open", "all")

# Only the fields the mappers below actually read.
_INCIDENT_SELECT = "id,displayName,severity,status,createdDateTime"
# /security/alerts_v2 gets NO $select. Verified live 2026-12-06:
# `$select=mitreTechniques` there is HTTP 500, alone or beside any other field,
# so list_alerts failed on every call whatever its arguments. The other six
# fields select fine, and the same field inside an incident's $expand works
# (below). The findings need the techniques, so the whole alert is fetched: about
# 12 KB an alert against 0.3 KB selected (measured live, before the 500), each
# one dragging its `evidence[]` array along. That is network cost only; the
# mapper keeps the same few fields either way.

# /security/incidents omits `alerts` entirely unless it is expanded, so the
# correlated-alert count was always 0 and the escalation rule below could never
# fire. Bare $expand costs ~15 KB per incident; the nested $select brings five
# expanded incidents back to 4.9 KB (measured live).
_INCIDENT_EXPAND = "alerts($select=id,severity,status,mitreTechniques)"

# createdDateTime is the ONLY orderable field here. Verified live:
# `$orderby=lastUpdateDateTime desc` is accepted and silently ignored (the same
# trap Intune's managedDevices sets), and `$orderby=severity desc` is HTTP 400.
# Ordering must be requested explicitly — despite the documentation, the
# unordered page is NOT newest-first.
_ORDER_BY = "createdDateTime desc"

# Cap rows/items returned to keep payloads small-model-safe.
_MAX_HUNT_ROWS = 50

_HUNT_CATEGORIES = ("network", "process", "logon", "email")
_INDICATOR_REQUIRED = frozenset({"network", "process"})
# No backslash: it is the KQL escape char inside "..." string literals — a path
# like C:\Temp\x or a trailing \ would break out of the quoted indicator.
_INDICATOR_RE = re.compile(r"^[A-Za-z0-9._:@/-]{1,120}$")
_MAX_HUNT_WINDOW_H = 720
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

# get_incident: the id lands in the URL path, so it is validated, never escaped.
_INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_MAX_INCIDENT_ALERTS = 25
_MAX_ENTITIES = 5
# Unlike list_incidents' expand, this one carries each alert's `evidence` array:
# it is the only place Graph says which host and account an alert is about.
_INCIDENT_DETAIL_EXPAND = (
    "alerts($select=id,title,severity,status,category,mitreTechniques,createdDateTime,evidence)")

# list_incidents' leading summary: one $count request per Graph severity plus one for the
# total, each with the state filter of the rows. Graph has no group-by here, and the page's
# own count covers only the severity floor asked for. Each list_incidents call is six
# requests; the Defender XDR incidents API documents 50 calls a minute and 1,500 an hour,
# so a caller looping on list_incidents meets throttling sooner than before (a throttled
# count reads "not read (HTTP 429)", and the rows still return).
_COUNT_SEVERITIES = ("high", "medium", "low", "informational")
_NOT_READ = "not read"
# The counts are awaited after the rows; past this, the rows return with counts unread.
_COUNT_DEADLINE_S = 20.0
_SEVERITY_NOTE = (
    "Defender has no critical severity. A row marked critical here is a high-severity "
    "incident with more than three alerts; it is counted under high.")
_SUMMARY_HINT = (
    "Take totals and per-severity counts from this summary; the rows that follow are one "
    "page at the severity floor asked for.")

# get_incident: techniques and exact keys on the incident finding.
_MAX_TECHNIQUES = 15
_TECHNIQUE_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
# Entra object ids are GUIDs; anything else is reported as no id, never passed on.
_OBJECT_ID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
                           r"[0-9A-Fa-f]{12}$")
# A name inside a "name: id" list may not carry the list's own separators.
_SEPARATORS_RE = re.compile(r"[\s,:]+")
_NO_SIGN_IN = " (not a sign-in name)"


def _sev(value: str) -> Severity:
    return _SEV.get(str(value).lower(), Severity.info)


def _meets(sev: Severity, minimum: str) -> bool:
    # Callers validate `minimum` against _MIN_RANK first, so index rather than
    # .get(): a silent default is what broke severity_min in the first place.
    return _RANK[sev] >= _MIN_RANK[minimum]


def _bad_arg(name: str, value: str, allowed: Any) -> Finding:
    """An unrecognized enum value is reported, never silently reinterpreted.

    Both arguments are validated even though the MCP layer declares them as
    Literals: a silently-defaulted argument is exactly the defect this module
    was fixed for, and tools.py is also called directly (scripts/report_gather).
    """
    return Finding(
        source="defender",
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=f"Unsupported {name} '{value}'",
        recommended_action=RecommendedAction(summary="Use one of: " + ", ".join(allowed) + "."),
    )


def _args(severity_min: str, state: str) -> tuple[str, str, Finding | None]:
    """Normalize case, then validate; the finding reports what the caller sent.

    Case is not semantic — "High" unambiguously means "high" — and small local
    models vary their casing, so folding it costs a round-trip for nothing. An
    unrecognized value still fails loudly: that is a different thing from
    silently reinterpreting one, which is the defect this module was fixed for.
    """
    sev, st = str(severity_min).strip().lower(), str(state).strip().lower()
    if sev not in _MIN_RANK:
        return sev, st, _bad_arg("severity_min", severity_min, _MIN_RANK)
    if st not in _STATES:
        return sev, st, _bad_arg("state", state, _STATES)
    return sev, st, None


def _is_closed(record: dict[str, Any], state: str, closed: tuple[str, ...]) -> bool:
    """Client-side backstop for the server-side status filter.

    Graph demonstrably accepts a query parameter and silently ignores it — this
    module already works around exactly that for $orderby=lastUpdateDateTime. If
    the status $filter were dropped the same way, an already-handled record would
    reappear as open with nothing to catch it, which is the staleness bug this
    module exists to close. The severity floor already gets this treatment via
    _meets(); status now matches it.

    Phrased as an exclusion, like the $filter it backs: a state we did not
    enumerate stays visible rather than being silently dropped.
    """
    if state == "all":
        return False
    return str(record.get("status", "")).strip().lower() in closed


def _query(
    limit: int,
    severity_min: str,
    state: str,
    closed: tuple[str, ...],
    select: str = "",
    expand: str = "",
) -> dict[str, Any]:
    """Params for a bounded, newest-first page filtered SERVER-side.

    The severity floor and the open/closed state both go into $filter. Applying
    either to an already-bounded page cannot reach the rows the bound excluded,
    so a tenant whose first page was resolved noise reported "no high alerts"
    while the high ones sat on page two.
    """
    clauses = []
    if state != "all":
        clauses += [f"status ne '{s}'" for s in closed]
    severities = _SEV_AT_OR_ABOVE[severity_min]
    if severities:
        clauses.append("(" + " or ".join(f"severity eq '{s}'" for s in severities) + ")")
    params: dict[str, Any] = {
        "$top": limit,
        "$count": "true",
        "$orderby": _ORDER_BY,
    }
    if select:
        params["$select"] = select
    if clauses:
        params["$filter"] = " and ".join(clauses)
    if expand:
        params["$expand"] = expand
    return params


def _truncation(page: dict[str, Any], shown: int, fetched: int) -> Finding | None:
    """A "showing M of N" note built from the SERVER's filtered total.

    $count reflects the $filter, so it counts what the caller asked for rather
    than the whole collection (2,172 incidents on the validation tenant, of
    which 5 were open).

    Truncation is judged on `fetched` — how many rows the server handed back —
    not on `shown`. With severity_min="critical" the server can only filter down
    to `high` and the escalation refinement happens here, so shown < fetched is
    normal and does NOT mean a page was cut short.
    """
    total = page.get("@odata.count")
    if isinstance(total, int) and not isinstance(total, bool):
        if total > fetched:
            return more_available_finding("defender", shown=shown, total=total)
        return None
    if page.get("@odata.nextLink"):
        return more_available_finding("defender", shown=shown)
    return None


async def get_secure_score(gc: GraphClient) -> list[Finding]:
    try:
        # secureScores is a daily-snapshot time series returned newest-first; we
        # only need the latest. Fetch a single page ($top=1) — never get_all,
        # which would follow @odata.nextLink through ~13 months of history.
        page = await gc.get("/security/secureScores", params={"$top": 1})
    except GraphError as e:
        finding = map_graph_error(
            e, "defender", "SecurityEvents.Read.All", "Microsoft Secure Score"
        )
        if finding:
            return [finding]
        raise
    scores = page.get("value", [])
    if not scores:
        return []
    s = scores[0]
    current = float(s.get("currentScore", 0) or 0)
    maximum = float(s.get("maxScore", 0) or 0)
    pct = (current / maximum * 100) if maximum else 0.0
    if pct < 40:
        sev = Severity.high
    elif pct < 70:
        sev = Severity.medium
    else:
        sev = Severity.low
    return [
        Finding(
            source="defender",
            finding_type=FindingType.posture,
            severity=sev,
            title=f"Microsoft Secure Score: {current:.0f}/{maximum:.0f} ({pct:.0f}%)",
            entity=Entity(kind=EntityKind.tenant, id="tenant"),
            evidence=[
                Evidence(key="headline", value=f"{pct:.0f}%"),
                Evidence(key="current_score", value=f"{current:.1f}"),
                Evidence(key="max_score", value=f"{maximum:.1f}"),
            ],
            recommended_action=RecommendedAction(
                summary="Review Secure Score improvement actions to raise posture."
            ),
            observed_at=s.get("createdDateTime"),
        )
    ]


def _incident_finding(
    inc: dict[str, Any], sev: Severity, alert_count: int, extra: list[Evidence] | None = None
) -> Finding:
    return Finding(
        source="defender",
        finding_type=FindingType.incident,
        severity=sev,
        title=inc.get("displayName", "Defender incident"),
        entity=Entity(kind=EntityKind.tenant, id=str(inc.get("id", "unknown"))),
        evidence=[
            Evidence(key="alerts", value=str(alert_count)),
            Evidence(key="status", value=str(inc.get("status", ""))),
            *(extra or []),
        ],
        recommended_action=RecommendedAction(
            summary="Investigate the incident and its correlated alerts in Defender."
        ),
        observed_at=inc.get("createdDateTime"),
    )


def _alert_finding(
    alert: dict[str, Any],
    sev: Severity,
    incident_id: str = "",
    entities: list[Evidence] | None = None,
) -> Finding:
    refs = [Reference(type="mitre", id=t) for t in (alert.get("mitreTechniques") or [])]
    evidence = [
        Evidence(key="status", value=str(alert.get("status", ""))),
        Evidence(key="category", value=str(alert.get("category", ""))),
    ]
    if incident_id:
        evidence.insert(0, Evidence(key="incident_id", value=incident_id))
    return Finding(
        source="defender",
        finding_type=FindingType.alert,
        severity=sev,
        title=alert.get("title", "Defender alert"),
        entity=Entity(kind=EntityKind.tenant, id=str(alert.get("id", "unknown"))),
        evidence=[*evidence, *(entities or [])],
        references=refs,
        recommended_action=RecommendedAction(summary="Triage the alert in Defender."),
        observed_at=alert.get("createdDateTime"),
    )


async def _incident_count(gc: GraphClient, clauses: list[str]) -> int | str:
    """The server's count of incidents matching `clauses`, or "not read (<reason>)".

    Never a page count and never zero for a failure: a count that cannot be had is said
    to be unread, with the HTTP status or the kind of failure (not the message, which
    can repeat a filter value back).
    """
    params: dict[str, Any] = {"$top": 1, "$count": "true", "$select": "id"}
    if clauses:
        params["$filter"] = " and ".join(clauses)
    try:
        page = await gc.get("/security/incidents", params=params)
    except GraphError as e:
        return f"{_NOT_READ} (HTTP {e.status})"
    except httpx.TimeoutException:
        return f"{_NOT_READ} (timeout)"
    except httpx.HTTPError:
        return f"{_NOT_READ} (network error)"
    except ValueError:  # a body that is not JSON
        return f"{_NOT_READ} (bad response)"
    count = page.get("@odata.count") if isinstance(page, dict) else None
    if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
        return count
    return f"{_NOT_READ} (no count returned)"


async def _incident_summary(gc: GraphClient, state: str, severity_min: str) -> Finding:
    """Totals and per-severity counts for the state asked, whatever the severity floor."""
    base = [] if state == "all" else [f"status ne '{s}'" for s in _INCIDENT_CLOSED]
    try:
        total, *per = await asyncio.wait_for(asyncio.gather(
            _incident_count(gc, base),
            *(_incident_count(gc, [*base, f"severity eq '{s}'"]) for s in _COUNT_SEVERITIES),
        ), timeout=_COUNT_DEADLINE_S)
    except TimeoutError:
        total, per = f"{_NOT_READ} (timeout)", [f"{_NOT_READ} (timeout)"] * 4
    counts: dict[str, int | str] = dict(zip(_COUNT_SEVERITIES, per, strict=True))
    other: int | str = f"{_NOT_READ} (a count above was not read)"
    if isinstance(total, int) and all(isinstance(v, int) for v in per):
        rest = total - sum(v for v in per if isinstance(v, int))
        if rest >= 0:
            other = rest
        else:
            # More by severity than in total: Graph ignored a severity filter, or the
            # incidents changed between the requests. Neither gives a number to quote.
            bad = f"{_NOT_READ} (the severity counts do not add up to the total)"
            counts = dict.fromkeys(_COUNT_SEVERITIES, bad)
            other = bad

    def short(v: int | str) -> str:
        return str(v) if isinstance(v, int) else _NOT_READ

    scope = "open" if state == "open" else "open and closed"
    lead = "Open Defender incidents" if state == "open" else "Defender incidents, open and closed"
    parts = ", ".join(f"{s} {short(v)}" for s, v in counts.items())
    evidence = [
        Evidence(key="headline", value=f"{short(total)} {scope}"),
        Evidence(key="incidents_scope", value=scope),
        Evidence(key="incidents_total", value=str(total)),
        *(Evidence(key=f"incidents_{s}", value=str(v)) for s, v in counts.items()),
        Evidence(key="incidents_other_severity", value=str(other)),
        Evidence(key="severity_note", value=_SEVERITY_NOTE),
        Evidence(key="rows_severity_floor", value=severity_min),
    ]
    return summary_finding(
        "defender", f"{lead}: {short(total)} ({parts})", evidence, hint=_SUMMARY_HINT)


async def list_incidents(
    gc: GraphClient, severity_min: str = "medium", limit: int = 25, state: str = "open"
) -> list[Finding]:
    limit = clamp_limit(limit)
    severity_min, state, bad = _args(severity_min, state)
    if bad:
        return [bad]
    try:
        page = await gc.get(
            "/security/incidents",
            params=_query(
                limit, severity_min, state, _INCIDENT_CLOSED, _INCIDENT_SELECT, _INCIDENT_EXPAND
            ),
        )
    except GraphError as e:
        finding = map_graph_error(e, "defender", "SecurityIncident.Read.All", "Defender incidents")
        if finding:
            return [finding]
        raise
    raw = page.get("value", [])
    findings: list[Finding] = []
    for inc in raw:
        if _is_closed(inc, state, _INCIDENT_CLOSED):
            continue
        alerts = inc.get("alerts") or []
        sev = _sev(inc.get("severity", "medium"))
        # A high-severity incident correlating many alerts is treated as critical.
        if sev == Severity.high and len(alerts) > 3:
            sev = Severity.critical
        if not _meets(sev, severity_min):
            continue
        findings.append(_incident_finding(inc, sev, len(alerts)))
    findings = findings[:limit]
    note = _truncation(page, len(findings), len(raw))
    if note:
        findings.append(note)
    return [await _incident_summary(gc, state, severity_min), *findings]


def _clean_name(value: Any) -> str:
    """A platform name made safe for a comma-separated "name: id" list."""
    return _SEPARATORS_RE.sub(" ", str(value or "")).strip()


def _alert_entities(
    alert: dict[str, Any],
) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """(hosts, accounts) named by one alert's evidence, in order, unfiltered.

    Each is (name, id). A host's name is its DNS name, else its bare host name; its id
    is the Defender device id (what isolate_host takes). An account's name is its sign-in
    name, else its account name marked as not one; its id is the Entra object id (what
    get_user_risk takes). A missing or malformed id is "".
    """
    hosts: list[tuple[str, str]] = []
    accounts: list[tuple[str, str]] = []
    for item in alert.get("evidence") or []:
        if not isinstance(item, dict):
            continue
        kind = str(item.get("@odata.type", ""))
        if kind.endswith("deviceEvidence"):
            name = _clean_name(item.get("deviceDnsName") or item.get("hostName"))
            device_id = str(item.get("mdeDeviceId") or "").strip()
            hosts.append((name, device_id if _DEVICE_ID_RE.match(device_id) else ""))
        elif kind.endswith("userEvidence"):
            acct = item.get("userAccount") or {}
            if not isinstance(acct, dict):
                continue
            upn = _clean_name(acct.get("userPrincipalName"))
            name = upn or _clean_name(acct.get("accountName"))
            if name and not upn:
                name += _NO_SIGN_IN
            object_id = str(acct.get("azureAdUserId") or "").strip()
            accounts.append((name, object_id if _OBJECT_ID_RE.match(object_id) else ""))
    return hosts, accounts


def _id_pairs(key: str, pairs: list[tuple[str, str]], missing: str) -> list[Evidence]:
    """`name: id` for each distinct name (ignoring case), the account mark left off the
    name. A name seen with and without an id keeps the first id seen, never both."""
    ids: dict[str, tuple[str, str]] = {}
    for name, ident in pairs:
        name = name.removesuffix(_NO_SIGN_IN)
        if not name:
            continue
        seen = ids.get(name.lower())
        if seen is None or (not seen[1] and ident):
            ids[name.lower()] = (seen[0] if seen else name, ident)
    return _entity_evidence(key, [f"{n}: {i or missing}" for n, i in ids.values()])


def _techniques(alerts: list[dict[str, Any]]) -> list[str]:
    """Every alert's MITRE technique ids, first seen first, well-formed ones only."""
    seen: list[str] = []
    for alert in alerts:
        for t in alert.get("mitreTechniques") or []:
            t = str(t).strip()
            if _TECHNIQUE_RE.match(t) and t not in seen:
                seen.append(t)
    return seen


def _unique(values: list[str]) -> list[str]:
    """De-duplicate ignoring case, drop blanks, keep the first spelling and order."""
    seen: set[str] = set()
    out: list[str] = []
    for v in values:
        if v and v.lower() not in seen:
            seen.add(v.lower())
            out.append(v)
    return out


def _entity_evidence(key: str, values: list[str]) -> list[Evidence]:
    uniq = _unique(values)
    if not uniq:
        return []
    text = ", ".join(uniq[:_MAX_ENTITIES])
    if len(uniq) > _MAX_ENTITIES:
        text += f", +{len(uniq) - _MAX_ENTITIES} more"
    return [Evidence(key=key, value=text)]


async def get_incident(gc: GraphClient, incident_id: str) -> list[Finding]:
    iid = str(incident_id).strip()
    if not _INCIDENT_ID_RE.match(iid):
        return _hunt_guidance(
            "incident_id is not a valid Defender incident id.",
            "Use the id exactly as returned by list_incidents (letters, digits, hyphens).",
        )
    try:
        inc = await gc.get(
            f"/security/incidents/{iid}",
            params={"$select": _INCIDENT_SELECT, "$expand": _INCIDENT_DETAIL_EXPAND},
        )
    except GraphError as e:
        finding = map_graph_error(e, "defender", "SecurityIncident.Read.All", "Defender incidents")
        if finding:
            return [finding]
        if e.status == 404:
            return [
                Finding(
                    source="defender",
                    finding_type=FindingType.posture,
                    severity=Severity.info,
                    title=f"No Defender incident with id {iid}",
                    recommended_action=RecommendedAction(
                        summary="Use an incident id returned by list_incidents."
                    ),
                )
            ]
        raise
    alerts = [a for a in (inc.get("alerts") or []) if isinstance(a, dict)]
    # The incident-level union keeps Graph's own alert order ("first seen"); only
    # the alert findings are re-ordered newest first.
    per_alert = [_alert_entities(a) for a in alerts]
    all_hosts = [h for hs, _ in per_alert for h in hs]
    all_accounts = [a for _, ac in per_alert for a in ac]
    techniques = _techniques(alerts)
    extra = _entity_evidence("hosts", [name for name, _ in all_hosts])
    extra += _id_pairs("host_ids", all_hosts, "no device id")
    extra += _entity_evidence("accounts", [name for name, _ in all_accounts])
    extra += _id_pairs("account_ids", all_accounts, "no object id")
    if techniques:
        shown = ", ".join(techniques[:_MAX_TECHNIQUES])
        if len(techniques) > _MAX_TECHNIQUES:
            shown += f", +{len(techniques) - _MAX_TECHNIQUES} more"
        extra.append(Evidence(key="techniques", value=shown))
    ordered = sorted(
        zip(alerts, per_alert, strict=True),
        key=lambda pair: str(pair[0].get("createdDateTime") or ""),
        reverse=True,
    )[:_MAX_INCIDENT_ALERTS]
    sev = _sev(inc.get("severity", "medium"))
    if sev == Severity.high and len(alerts) > 3:
        sev = Severity.critical
    head = _incident_finding(inc, sev, len(alerts), extra)
    head.references = [Reference(type="mitre", id=t) for t in techniques[:_MAX_TECHNIQUES]]
    findings = [head]
    for alert, (hosts, accounts) in ordered:
        entities = (_entity_evidence("hosts", [name for name, _ in hosts])
                    + _entity_evidence("accounts", [name for name, _ in accounts]))
        findings.append(
            _alert_finding(
                alert, _sev(alert.get("severity", "medium")), str(inc.get("id", iid)), entities
            )
        )
    if len(alerts) > _MAX_INCIDENT_ALERTS:
        findings.append(
            more_available_finding("defender", shown=_MAX_INCIDENT_ALERTS, total=len(alerts))
        )
    return findings


async def list_alerts(
    gc: GraphClient, severity_min: str = "high", limit: int = 25, state: str = "open"
) -> list[Finding]:
    limit = clamp_limit(limit)
    severity_min, state, bad = _args(severity_min, state)
    if bad:
        return [bad]
    try:
        page = await gc.get(
            "/security/alerts_v2",
            params=_query(limit, severity_min, state, _ALERT_CLOSED),
        )
    except GraphError as e:
        finding = map_graph_error(e, "defender", "SecurityAlert.Read.All", "Defender alerts")
        if finding:
            return [finding]
        raise
    raw = page.get("value", [])
    findings: list[Finding] = []
    for alert in raw:
        if _is_closed(alert, state, _ALERT_CLOSED):
            continue
        sev = _sev(alert.get("severity", "medium"))
        if not _meets(sev, severity_min):
            continue
        findings.append(_alert_finding(alert, sev))
    findings = findings[:limit]
    note = _truncation(page, len(findings), len(raw))
    if note:
        findings.append(note)
    return findings


async def _execute_hunt(gc: GraphClient, kql: str) -> list[Finding]:
    try:
        resp = await gc.post("/security/runHuntingQuery", {"Query": kql})
    except GraphError as e:
        finding = map_graph_error(e, "defender", "ThreatHunting.Read.All", "advanced hunting")
        if finding:
            return [finding]
        if e.status == 400:
            # A bad query (syntax / unknown field) is a fixable failure, not a crash
            # (Critical Rule 4: every failure a finding). e.message is already redacted.
            return _hunt_guidance(
                "Advanced hunting query failed (400 — invalid KQL or field name).",
                f"Refine the query and retry. {e.message}",
            )
        raise
    rows = resp.get("results") or []
    sample = rows[:_MAX_HUNT_ROWS]
    evidence = [Evidence(key=f"row_{i}", value=str(row)) for i, row in enumerate(sample)]
    return [
        Finding(
            source="defender",
            finding_type=FindingType.hunt_result,
            severity=Severity.info,
            title=f"Hunting query returned {len(rows)} row(s)"
            + (f" (showing first {_MAX_HUNT_ROWS})" if len(rows) > _MAX_HUNT_ROWS else ""),
            evidence=evidence,
            recommended_action=RecommendedAction(
                summary="Review the returned rows; refine the query to investigate further."
            ),
        )
    ]


async def run_hunting_query(gc: GraphClient, kql: str) -> list[Finding]:
    return await _execute_hunt(gc, kql)


def _hunt_guidance(title: str, summary: str) -> list[Finding]:
    return [
        Finding(
            source="defender",
            finding_type=FindingType.posture,
            severity=Severity.info,
            title=title,
            recommended_action=RecommendedAction(summary=summary),
        )
    ]


def _build_hunt_kql(category: str, ind: str, hours: int) -> str:
    n = _MAX_HUNT_ROWS
    if category == "network":
        return (
            "DeviceNetworkEvents\n"
            f"| where Timestamp > ago({hours}h)\n"
            f'| where RemoteUrl contains "{ind}" or RemoteIP == "{ind}"\n'
            "| project Timestamp, DeviceName, RemoteUrl, RemoteIP, RemotePort, "
            "InitiatingProcessFileName, ActionType\n"
            f"| take {n}"
        )
    if category == "process":
        return (
            "DeviceProcessEvents\n"
            f"| where Timestamp > ago({hours}h)\n"
            f'| where FileName has "{ind}" or ProcessCommandLine contains "{ind}"\n'
            "| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine\n"
            f"| take {n}"
        )
    if category == "logon":
        acct = f'| where AccountName has "{ind}"\n' if ind else ""
        return (
            "DeviceLogonEvents\n"
            f"| where Timestamp > ago({hours}h)\n"
            '| where ActionType == "LogonFailed"\n'
            f"{acct}"
            "| summarize Failures = count() by AccountName, DeviceName, bin(Timestamp, 1h)\n"
            "| where Failures > 10\n"
            f"| take {n}"
        )
    filt = (
        f'| where SenderFromAddress has "{ind}" or Subject contains "{ind}"\n' if ind else ""
    )
    return (
        "EmailEvents\n"
        f"| where Timestamp > ago({hours}h)\n"
        '| where ThreatTypes has "Phish" or ThreatTypes has "Malware"\n'
        f"{filt}"
        "| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes\n"
        f"| take {n}"
    )


async def hunt(
    gc: GraphClient, category: str, indicator: str = "", time_window_hours: int = 24
) -> list[Finding]:
    cat = category.strip().lower()
    if cat not in _HUNT_CATEGORIES:
        return _hunt_guidance(
            f"Unknown hunt category '{category}'.",
            "Use one of: network, process, logon, email.",
        )
    ind = indicator.strip()
    if cat in _INDICATOR_REQUIRED and not ind:
        return _hunt_guidance(
            f"The {cat} hunt needs an indicator.",
            "network: a domain or IP; process: a name or command-line fragment.",
        )
    if ind and not _INDICATOR_RE.match(ind):
        return _hunt_guidance(
            "Indicator contains unsupported characters.",
            "Use a plain domain, IP, process name, path, or account.",
        )
    hours = clamp_limit(time_window_hours, default=24, maximum=_MAX_HUNT_WINDOW_H)
    kql = _build_hunt_kql(cat, ind, hours)
    return await _execute_hunt(gc, kql)


def _intent_finding(action_name: str, verb: str, device_id: str, comment: str,
                    extra: list[Evidence]) -> Finding:
    return Finding(
        source="defender",
        finding_type=FindingType.action,
        severity=Severity.high,
        title=f"Pending action: {verb} host {device_id} (requires confirmation)",
        entity=Entity(kind=EntityKind.host, id=device_id),
        evidence=[Evidence(key="comment", value=comment), *extra],
        recommended_action=RecommendedAction(
            summary=(
                "To execute: an operator approves this action in their "
                "confirm_action.py --watch terminal, then you call this tool again "
                "with the SAME arguments.\n"
                "Token fallback: python scripts/confirm_action.py "
                f"{action_name.split('.')[-1]} {device_id}\n"
                "then pass the printed confirmation_token."
            ),
            gated_action=action_name,
            confidence="high",
        ),
    )


def _gate_refusal(action_name: str, device_id: str, exc: GateDenied) -> Finding:
    return Finding(
        source="defender",
        finding_type=FindingType.action,
        severity=Severity.info,
        title=f"Action {action_name} not taken for {device_id}: {exc}",
        entity=Entity(kind=EntityKind.host, id=device_id),
        recommended_action=RecommendedAction(
            summary=(
                "Set DEFENDER_ALLOW_WRITE=true and supply a fresh token from "
                "scripts/confirm_action.py, then retry."
            ),
            gated_action=action_name,
            confidence="high",
        ),
    )


async def _run_machine_action(
    sec: Any, gate: GatedAction, device_id: str, comment: str, confirmation_token: str,
    actor: str, path: str, body: dict[str, Any], verb: str, intent_extra: list[Evidence],
) -> list[Finding]:
    if (refused := cloud_refusal("defender", gate.name)) is not None:
        return [refused]
    if not _DEVICE_ID_RE.match(device_id):
        return [
            Finding(
                source="defender",
                finding_type=FindingType.action,
                severity=Severity.info,
                title="Action not taken: device_id contains unsupported characters",
                recommended_action=RecommendedAction(
                    summary="Use the device id exactly as returned by list_devices.",
                    gated_action=gate.name,
                    confidence="high",
                ),
            )
        ]
    if not confirmation_token and not gate.has_approval(device_id):
        gate.record_request(device_id)
        return [_intent_finding(gate.name, verb, device_id, comment, intent_extra)]
    try:
        result = await gate.execute_async(
            target=device_id,
            actor=actor,
            token=confirmation_token,
            run=lambda: sec.post(path, body),
        )
    except GateDenied as e:
        return [_gate_refusal(gate.name, device_id, e)]
    except GraphError as e:
        finding = map_graph_error(e, "defender", "Machine.Isolate", f"host {verb}")
        if finding:
            return [finding]
        # Unmapped platform error (e.g. 404 unknown device, 400 already isolated):
        # degrade to a graceful finding rather than raising. The single-use token
        # was already consumed, so retrying requires a fresh confirmation token.
        return [
            Finding(
                source="defender",
                finding_type=FindingType.action,
                severity=Severity.info,
                title=f"Action not applied: {verb} host {device_id} (platform error {e.status})",
                entity=Entity(kind=EntityKind.host, id=device_id),
                evidence=[Evidence(key="error", value=e.message)],
                recommended_action=RecommendedAction(
                    summary=(
                        f"The Defender API rejected the {verb} request. Verify the "
                        "device_id and retry with a fresh confirmation token."
                    ),
                    gated_action=gate.name,
                    confidence="high",
                ),
            )
        ]
    return [
        Finding(
            source="defender",
            finding_type=FindingType.action,
            severity=Severity.info,
            title=f"Action completed: {verb} host {device_id}",
            entity=Entity(kind=EntityKind.host, id=device_id),
            evidence=[
                Evidence(key="machine_action_id", value=str(result.get("id", ""))),
                Evidence(key="status", value=str(result.get("status", "submitted"))),
            ],
            recommended_action=RecommendedAction(
                summary=f"Track the machine action in Defender; {verb} is asynchronous.",
                gated_action=gate.name,
                confidence="high",
            ),
        )
    ]


async def isolate_host(
    sec: Any, gate: GatedAction, device_id: str, comment: str,
    confirmation_token: str = "", actor: str = "mcp-operator",
) -> list[Finding]:
    """Isolate a device from the network (gated write). No token and no watcher
    approval → intent only."""
    return await _run_machine_action(
        sec, gate, device_id, comment, confirmation_token, actor,
        path=f"/machines/{device_id}/isolate",
        body={"Comment": comment, "IsolationType": "Full"},
        verb="isolate",
        intent_extra=[Evidence(key="isolation_type", value="Full")],
    )


async def release_host(
    sec: Any, gate: GatedAction, device_id: str, comment: str,
    confirmation_token: str = "", actor: str = "mcp-operator",
) -> list[Finding]:
    """Release a device from isolation (gated write). No token and no watcher
    approval → intent only."""
    return await _run_machine_action(
        sec, gate, device_id, comment, confirmation_token, actor,
        path=f"/machines/{device_id}/unisolate",
        body={"Comment": comment},
        verb="release",
        intent_extra=[],
    )
