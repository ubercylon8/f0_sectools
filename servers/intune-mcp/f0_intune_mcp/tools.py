"""Microsoft Intune read tools -> findings.

Read-only. Every tool catches a Graph 403 (or an unlicensed-Intune 4xx) and returns a
posture finding naming the missing permission, so a partially-configured or unlicensed
tenant still produces actionable guidance instead of failing. What a tool RETURNS is always
one bounded page. Two tools READ more than they return: the compliance summary and the
stale list read the device list up to `_DEVICE_CAP`, because the platform can neither count
nor order it (see `_read_devices`), and say so whenever that read was cut.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from f0_sectools_core.auth.graph import GraphError, odata_quote
from f0_sectools_core.graph_errors import map_graph_error
from f0_sectools_core.paging import clamp_limit, more_available_finding, truncation_finding
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Severity,
)

_PERM = "DeviceManagementManagedDevices.Read.All"
_CONFIG_PERM = "DeviceManagementConfiguration.Read.All"

_COMPLIANCE_SEV = {
    "compliant": Severity.info,
    "configmanager": Severity.info,
    "ingraceperiod": Severity.low,
    "unknown": Severity.medium,
    "conflict": Severity.medium,
    "error": Severity.medium,
    "noncompliant": Severity.high,
}
# model-facing enum -> Graph complianceState filter value
_COMPLIANCE_FILTER = {
    "compliant": "compliant",
    "noncompliant": "noncompliant",
    "ingraceperiod": "inGracePeriod",
    "unknown": "unknown",
}
_DEVICE_SELECT = (
    "id,deviceName,operatingSystem,osVersion,complianceState,isEncrypted,"
    "managedDeviceOwnerType,lastSyncDateTime,userPrincipalName"
)


def _sev(state: str) -> Severity:
    return _COMPLIANCE_SEV.get(str(state).lower(), Severity.info)


# Truncation signals differ PER ENDPOINT here, and @odata.count is a trap on two
# of the three. Live-probed 2026-07-25 ($top=3 against a tenant of over a thousand devices):
#
#   managedDevices            $top=3            -> count=3    (echoes the PAGE)
#                             $top=3&$count=true-> the true total but ZERO rows
#                             => count is unusable either way; nextLink is reliable.
#   deviceConfigurations      $top=3&$count=true-> count=2 of 28 (echoes the page)
#                             => count is unusable; nextLink is reliable.
#   deviceCompliancePolicies  $top=3&$count=true-> count=9 = the TRUE total,
#                             and it never sends nextLink => count is required.
#
# So the "trust the count" decision is per call site, not a blanket parameter.
# Believing the unasked count is what made a five-row page of a large fleet report no
# truncation.
_COUNTABLE = {"$count": "true"}


def _truncation(
    page: dict[str, Any], shown: int, fetched: int, trust_count: bool = False
) -> Finding | None:
    """Turn Graph's paging signals into a "showing M of N" note, or None."""
    total = page.get("@odata.count") if trust_count else None
    if not isinstance(total, int) or isinstance(total, bool):
        total = None
    return truncation_finding(
        "intune", shown=shown, fetched=fetched, total=total,
        has_more=bool(page.get("@odata.nextLink")),
    )


_DEVICES_PATH = "/deviceManagement/managedDevices"
# The most devices one call reads. At the page size below that is ten requests.
_DEVICE_CAP = 10_000
_DEVICE_PAGE = 1000
# A device is stale when it has not synced for this many days (list_stale_devices takes
# its own window; everywhere else this one applies and the summary states it).
STALE_DAYS = 30
# list_stale_devices bounds its `days` to 1..this: zero or less would call every device
# stale, and a huge value overflows the date arithmetic.
_MAX_STALE_DAYS = 3650

_UNENCRYPTED, _STALE, _NONCOMPLIANT = "unencrypted", "stale", "noncompliant"
# Worst first. More gaps come first; among two gaps, a device that is unencrypted and out
# of contact leads (its data is exposed and it cannot be reached to fix), then unencrypted
# and non-compliant, then stale and non-compliant.
_GAP_ORDER: tuple[tuple[str, ...], ...] = (
    (_UNENCRYPTED, _STALE, _NONCOMPLIANT),
    (_UNENCRYPTED, _STALE),
    (_UNENCRYPTED, _NONCOMPLIANT),
    (_STALE, _NONCOMPLIANT),
    (_UNENCRYPTED,),
    (_STALE,),
    (_NONCOMPLIANT,),
    (),
)
_NOT_READ = "not read"
_ENCRYPTION_NOTE = (
    "Intune does not report disk encryption for Linux devices (the field reads false whether "
    "or not the disk is encrypted), so they are counted under "
    "devices_encryption_not_reported, never under devices_unencrypted."
)


async def _read_devices(gc: Any, odata_filter: str = "") -> tuple[list[dict[str, Any]], bool]:
    """The device list, up to `_DEVICE_CAP`, and whether the platform had more.

    Counting and ranking happen here in Python because the platform cannot do either
    (probed live 2026-12-20): a filter on `isEncrypted` is refused with a 400, `$count`
    with a compliance filter returns a number that is not the number of rows, and
    `$orderby` on the last-sync date is ignored. A caller that gets True must not present
    a count of these devices as a total.
    """
    params: dict[str, Any] = {"$top": _DEVICE_PAGE, "$select": _DEVICE_SELECT}
    if odata_filter:
        params["$filter"] = odata_filter
    devices, more = await gc.get_up_to(_DEVICES_PATH, params=params, cap=_DEVICE_CAP)
    return devices, more


def _encryption(d: dict[str, Any]) -> str:
    """`encrypted`, `unencrypted`, or `not reported` (Linux, or no true/false value)."""
    value = d.get("isEncrypted")
    if str(d.get("operatingSystem", "")).strip().lower() == "linux" or not isinstance(value, bool):
        return "not reported"
    return "encrypted" if value else _UNENCRYPTED


def _gaps(d: dict[str, Any], cutoff: datetime) -> tuple[str, ...]:
    """The device's gaps, in the fixed order unencrypted, stale, noncompliant."""
    synced = _parse_dt(str(d.get("lastSyncDateTime") or ""))
    found = []
    if _encryption(d) == _UNENCRYPTED:
        found.append(_UNENCRYPTED)
    if synced is not None and synced < cutoff:
        found.append(_STALE)
    if str(d.get("complianceState", "")).lower() == _NONCOMPLIANT:
        found.append(_NONCOMPLIANT)
    return tuple(found)


def _worst_first(d: dict[str, Any], cutoff: datetime) -> tuple[Any, ...]:
    """Sort key: gap combination, then company-owned before the rest, then longest since
    last sync, then name and id so equal devices keep one order."""
    synced = _parse_dt(str(d.get("lastSyncDateTime") or ""))
    return (
        _GAP_ORDER.index(_gaps(d, cutoff)),
        0 if str(d.get("managedDeviceOwnerType", "")).lower() == "company" else 1,
        synced is None,
        synced or datetime.max.replace(tzinfo=UTC),
        str(d.get("deviceName") or ""),
        str(d.get("id") or ""),
    )


def _default_cutoff(now: datetime | None) -> datetime:
    return (now or datetime.now(UTC)) - timedelta(days=STALE_DAYS)


def _device_finding(d: dict[str, Any], cutoff: datetime | None = None) -> Finding:
    cutoff = cutoff or _default_cutoff(None)
    encryption = _encryption(d)
    encrypted = encryption if encryption == "not reported" else str(d.get("isEncrypted", ""))
    name = d.get("deviceName") or d.get("id", "unknown")
    os_str = f"{d.get('operatingSystem', '')} {d.get('osVersion', '')}".strip()
    return Finding(
        source="intune",
        finding_type=FindingType.posture,
        severity=_sev(d.get("complianceState", "unknown")),
        title=f"Managed device {name}: {d.get('complianceState', 'unknown')}",
        entity=Entity(kind=EntityKind.host, id=str(d.get("id", "")), name=d.get("deviceName")),
        evidence=[
            Evidence(key="os", value=os_str),
            Evidence(key="compliance", value=str(d.get("complianceState", ""))),
            Evidence(key="encrypted", value=encrypted),
            Evidence(key="owner", value=str(d.get("managedDeviceOwnerType", ""))),
            Evidence(key="user", value=str(d.get("userPrincipalName", ""))),
            Evidence(key="last_sync", value=str(d.get("lastSyncDateTime", ""))),
            Evidence(key="gaps", value=", ".join(_gaps(d, cutoff)) or "none"),
        ],
        observed_at=d.get("lastSyncDateTime"),
    )


async def list_managed_devices(
    gc: Any, compliance: str = "all", limit: int = 25, now: datetime | None = None,
) -> list[Finding]:
    limit = clamp_limit(limit)
    cutoff = _default_cutoff(now)
    params: dict[str, Any] = {"$top": limit, "$select": _DEVICE_SELECT}
    filt = _COMPLIANCE_FILTER.get(str(compliance).lower())
    if filt:
        params["$filter"] = f"complianceState eq '{filt}'"
    try:
        resp = await gc.get("/deviceManagement/managedDevices", params=params)
    except GraphError as e:
        finding = map_graph_error(e, "intune", _PERM, "Intune managed devices")
        if finding:
            return [finding]
        raise
    rows = resp.get("value") or []
    out = [_device_finding(d, cutoff) for d in rows[:limit]]
    note = _truncation(resp, shown=len(out), fetched=len(rows))
    if note:
        out.append(note)
    return out


async def get_managed_device(gc: Any, device_name: str) -> list[Finding]:
    params = {
        "$filter": f"deviceName eq {odata_quote(device_name)}",
        "$select": _DEVICE_SELECT,
        "$top": 1,
    }
    try:
        resp = await gc.get("/deviceManagement/managedDevices", params=params)
    except GraphError as e:
        finding = map_graph_error(e, "intune", _PERM, "Intune managed device lookup")
        if finding:
            return [finding]
        raise
    rows = resp.get("value") or []
    if not rows:
        return [
            Finding(
                source="intune",
                finding_type=FindingType.posture,
                severity=Severity.info,
                title=f"No managed device named {device_name} found in Intune",
                entity=Entity(kind=EntityKind.host, id=device_name, name=device_name),
                recommended_action=RecommendedAction(
                    summary="The device may be unmanaged, or its Defender name differs from its "
                    "Intune device name — confirm the hostname."
                ),
            )
        ]
    return [_device_finding(rows[0])]


def _parse_dt(value: str) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    # a date with no zone is read as UTC, so it can be compared with the cutoff
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


async def list_stale_devices(
    gc: Any, days: int = 30, limit: int = 25, now: datetime | None = None,
) -> list[Finding]:
    # managedDevices silently IGNORES $orderby on lastSyncDateTime (confirmed live: asc and
    # desc return identical unordered pages), so the platform cannot give the worst page.
    # It DOES honor a server-side $filter, so read every stale device (up to the cap), rank
    # them here and return the worst `limit`. The client-side cutoff check stays as a
    # defensive backstop.
    limit = clamp_limit(limit)
    days = clamp_limit(days, default=STALE_DAYS, maximum=_MAX_STALE_DAYS)
    cutoff = (now or datetime.now(UTC)) - timedelta(days=days)
    cutoff_iso = cutoff.strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        fetched, more = await _read_devices(gc, f"lastSyncDateTime le {cutoff_iso}")
    except GraphError as e:
        finding = map_graph_error(e, "intune", _PERM, "Intune stale devices")
        if finding:
            return [finding]
        raise
    stale = [d for d in fetched if _STALE in _gaps(d, cutoff)]
    stale.sort(key=lambda d: _worst_first(d, cutoff))
    out: list[Finding] = []
    for d in stale[:limit]:
        f = _device_finding(d, cutoff)
        f.severity = Severity.medium
        dev_name = d.get("deviceName", d.get("id"))
        last_sync = d.get("lastSyncDateTime", "")
        f.title = f"Stale device {dev_name}: last sync {last_sync}"
        out.append(f)
    if more:
        # the platform held more stale devices than were read: no total, and the rows are
        # the worst of those read, not of the fleet
        out.append(more_available_finding(
            "intune", shown=len(out),
            hint=f"Only the first {len(fetched)} stale devices were read and ranked; "
                 "raise `days` to narrow the list.",
        ))
    elif len(stale) > len(out):
        out.append(more_available_finding(
            "intune", shown=len(out), total=len(stale),
            hint="Rows are worst first (most gaps, then company-owned, then longest since "
                 "last sync); raise limit to see more.",
        ))
    return out


def _fleet_evidence(
    devices: list[dict[str, Any]] | None, more: bool, cutoff: datetime,
    total: int, noncompliant: int, unread_reason: str = "",
) -> tuple[list[Evidence], str]:
    """Counts over the device list, and the words they add to the title.

    `devices` is None when the list could not be read: every count then reads "not read",
    never a number. When the list was cut, every count reads "at least N". `total` and
    `noncompliant` are the platform's own compliance counts: a whole list that disagrees
    with them is said to, because its counts then describe a different set of devices.
    """
    read = devices is not None
    devices = devices or []

    def show(n: int) -> str:
        if not read:
            return _NOT_READ
        return f"at least {n}" if more else str(n)

    gaps = [_gaps(d, cutoff) for d in devices]

    def having(*wanted: str) -> int:
        return sum(1 for g in gaps if all(w in g for w in wanted))

    per_os: dict[str, int] = {}
    for d, g in zip(devices, gaps, strict=True):
        if _UNENCRYPTED in g:
            os_name = str(d.get("operatingSystem") or "").strip() or "unknown"
            per_os[os_name] = per_os.get(os_name, 0) + 1
    ranked = sorted(per_os.items(), key=lambda kv: (-kv[1], kv[0]))
    parts = [f"{name}: {show(n)}" for name, n in ranked[:3]]
    if len(ranked) > 3:
        parts.append(f"other: {show(sum(n for _, n in ranked[3:]))}")
    if not read:
        state, by_os, matches = f"{_NOT_READ} ({unread_reason})", _NOT_READ, "not checked"
    elif more:
        state, matches = f"cut at {len(devices)} devices", "not checked"
        by_os = ", ".join(parts) or "none in the devices read"
    else:
        state, by_os = "complete", ", ".join(parts) or "none"
        same = len(devices) == total and having(_NONCOMPLIANT) == noncompliant
        matches = "yes" if same else "no"
    unencrypted, stale = show(having(_UNENCRYPTED)), show(having(_STALE))
    evidence = [
        Evidence(key="device_list", value=state),
        Evidence(key="devices_in_list", value=show(len(devices))),
        Evidence(key="device_list_matches_compliance_counts", value=matches),
        Evidence(key="stale_window_days", value=str(STALE_DAYS)),
        Evidence(key="devices_stale", value=stale),
        Evidence(key="devices_unencrypted", value=unencrypted),
        Evidence(key="unencrypted_by_os", value=by_os),
        Evidence(key="devices_encryption_not_reported", value=show(
            sum(1 for d in devices if _encryption(d) == "not reported"))),
        Evidence(key="encryption_note", value=_ENCRYPTION_NOTE),
        Evidence(key="stale_and_unencrypted", value=show(having(_STALE, _UNENCRYPTED))),
        Evidence(key="stale_and_noncompliant", value=show(having(_STALE, _NONCOMPLIANT))),
        Evidence(key="unencrypted_and_noncompliant",
                 value=show(having(_UNENCRYPTED, _NONCOMPLIANT))),
        Evidence(key="all_three_gaps",
                 value=show(having(_UNENCRYPTED, _STALE, _NONCOMPLIANT))),
        Evidence(key="devices_with_two_or_more_gaps",
                 value=show(sum(1 for g in gaps if len(g) >= 2))),
        Evidence(key="devices_without_sync_date", value=show(sum(
            1 for d in devices if _parse_dt(str(d.get("lastSyncDateTime") or "")) is None))),
    ]
    if not read:
        title = ""
    elif matches == "no":
        title = (f"; device list of {len(devices)} differs from the compliance counts: "
                 f"{unencrypted} unencrypted, {stale} stale in it")
    else:
        title = f"; {unencrypted} unencrypted, {stale} stale"
    return evidence, title


def _unread_reason(e: Exception) -> str:
    """Why the device list was not read: a status or a kind, never the platform's text
    (an error message can repeat a filter value back)."""
    if isinstance(e, GraphError):
        return f"HTTP {e.status}"
    return "timeout" if isinstance(e, httpx.TimeoutException) else "network error"


async def get_compliance_summary(gc: Any, now: datetime | None = None) -> list[Finding]:
    try:
        s = await gc.get("/deviceManagement/deviceCompliancePolicyDeviceStateSummary")
    except GraphError as e:
        finding = map_graph_error(e, "intune", _PERM, "Intune compliance summary")
        if finding:
            return [finding]
        raise
    # The six compliance counts are the platform's own. Encryption, staleness and their
    # overlaps are counted from the device list; if that read fails (a refusal, or a
    # timeout part-way through its pages) the six still return and the rest reads "not read".
    compliant = int(s.get("compliantDeviceCount", 0) or 0)
    noncompliant = int(s.get("nonCompliantDeviceCount", 0) or 0)
    grace = int(s.get("inGracePeriodCount", 0) or 0)
    unknown = int(s.get("unknownDeviceCount", 0) or 0)
    error = int(s.get("errorDeviceCount", 0) or 0)
    conflict = int(s.get("conflictDeviceCount", 0) or 0)
    total = compliant + noncompliant + grace + unknown + error + conflict
    devices: list[dict[str, Any]] | None
    reason = ""
    try:
        devices, more = await _read_devices(gc)
    except (GraphError, httpx.HTTPError) as e:
        devices, more, reason = None, False, _unread_reason(e)
    fleet, fleet_title = _fleet_evidence(
        devices, more, _default_cutoff(now), total, noncompliant, reason)
    sev = Severity.high if noncompliant else (Severity.low if (grace or unknown) else Severity.info)
    pct = round(compliant / total * 100) if total else 0
    return [
        Finding(
            source="intune",
            finding_type=FindingType.posture,
            severity=sev,
            title=(
                f"Intune device compliance: {compliant}/{total} compliant, "
                f"{noncompliant} non-compliant{fleet_title}"
            ),
            entity=Entity(kind=EntityKind.host, id="tenant"),
            evidence=[
                Evidence(key="headline", value=f"{pct}% compliant"),
                Evidence(key="devices_total", value=str(total)),
                Evidence(key="devices_compliant", value=str(compliant)),
                Evidence(key="devices_noncompliant", value=str(noncompliant)),
                Evidence(key="devices_in_grace_period", value=str(grace)),
                Evidence(key="devices_unknown", value=str(unknown)),
                Evidence(key="devices_error", value=str(error)),
                Evidence(key="devices_conflict", value=str(conflict)),
                *fleet,
            ],
            recommended_action=RecommendedAction(
                summary=(
                    "Investigate non-compliant and unknown devices with list_managed_devices; "
                    "list_stale_devices returns stale devices worst first, each with its gaps."
                )
            ),
        )
    ]


def _policy_finding(p: dict[str, Any], kind_label: str) -> Finding:
    name = p.get("displayName") or p.get("id", "unknown")
    odata = str(p.get("@odata.type", "")).split(".")[-1]
    return Finding(
        source="intune",
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=f"Intune {kind_label}: {name}",
        entity=Entity(
            kind=EntityKind.policy,
            id=str(p.get("id", "")),
            name=p.get("displayName"),
        ),
        evidence=[
            Evidence(key="type", value=odata),
            Evidence(key="description", value=str(p.get("description") or "")),
        ],
    )


async def list_compliance_policies(gc: Any, limit: int = 25) -> list[Finding]:
    limit = clamp_limit(limit)
    try:
        resp = await gc.get(
            "/deviceManagement/deviceCompliancePolicies",
            params={"$top": limit, **_COUNTABLE},
        )
    except GraphError as e:
        finding = map_graph_error(
            e, "intune", _CONFIG_PERM, "Intune compliance policies"
        )
        if finding:
            return [finding]
        raise
    rows = resp.get("value") or []
    out = [_policy_finding(p, "compliance policy") for p in rows[:limit]]
    note = _truncation(resp, shown=len(out), fetched=len(rows), trust_count=True)
    if note:
        out.append(note)
    return out


async def list_configuration_profiles(gc: Any, limit: int = 25) -> list[Finding]:
    limit = clamp_limit(limit)
    try:
        resp = await gc.get(
            "/deviceManagement/deviceConfigurations", params={"$top": limit}
        )
    except GraphError as e:
        finding = map_graph_error(
            e, "intune", _CONFIG_PERM, "Intune configuration profiles"
        )
        if finding:
            return [finding]
        raise
    rows = resp.get("value") or []
    out = [_policy_finding(p, "configuration profile") for p in rows[:limit]]
    note = _truncation(resp, shown=len(out), fetched=len(rows))
    if note:
        out.append(note)
    return out
