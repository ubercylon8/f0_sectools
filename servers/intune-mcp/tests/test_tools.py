from datetime import UTC, datetime, timedelta

import httpx
import pytest
import respx
from f0_intune_mcp.tools import (
    get_compliance_summary,
    get_managed_device,
    list_compliance_policies,
    list_configuration_profiles,
    list_managed_devices,
    list_stale_devices,
)
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.graph import GraphClient

CFG = PlatformConfig(tenant_id="t", client_id="c", client_secret="s")
TOKEN_URL = "https://login.microsoftonline.com/t/oauth2/v2.0/token"
GRAPH = "https://graph.microsoft.com/v1.0"
DEV = GRAPH + "/deviceManagement/managedDevices"
CPOL = GRAPH + "/deviceManagement/deviceCompliancePolicies"
CONF = GRAPH + "/deviceManagement/deviceConfigurations"


def _token(router):
    router.post(TOKEN_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    )


def _ago(days: int) -> str:
    """A Graph timestamp `days` before now.

    Device fixtures must be relative, never absolute. `list_stale_devices`
    derives its cutoff from `datetime.now(UTC)`, so a hardcoded date's
    relationship to that cutoff changes as wall-clock advances: the previous
    default, 2026-07-10T00:00:00Z, sat inside the default 30-day window when it
    was written and fell outside it on 2026-08-09, failing the suite on `main`
    with no code change.
    """
    return (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _device(name, compliance="compliant", encrypted=True, last_sync=None):
    last_sync = _ago(1) if last_sync is None else last_sync
    return {"id": name.lower(), "deviceName": name, "operatingSystem": "Windows",
            "osVersion": "10.0", "complianceState": compliance, "isEncrypted": encrypted,
            "managedDeviceOwnerType": "company", "lastSyncDateTime": last_sync,
            "userPrincipalName": "ada@corp.com"}


@pytest.mark.asyncio
async def test_list_managed_devices_maps_to_findings():
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(return_value=httpx.Response(200, json={"value": [_device("PC-1")]}))
        async with GraphClient(CFG) as gc:
            findings = await list_managed_devices(gc)
    assert findings[0].finding_type.value == "posture"
    assert findings[0].entity.kind.value == "host"
    assert findings[0].entity.name == "PC-1"


@pytest.mark.asyncio
async def test_list_managed_devices_noncompliant_high_severity_and_filter():
    with respx.mock as router:
        _token(router)
        route = router.get(DEV).mock(
            return_value=httpx.Response(200, json={"value": [_device("PC-2", "noncompliant")]})
        )
        async with GraphClient(CFG) as gc:
            findings = await list_managed_devices(gc, compliance="noncompliant")
    assert findings[0].severity.value == "high"
    # the compliance enum applied a $filter on complianceState
    url_str = str(route.calls[0].request.url)
    assert "complianceState" in url_str and "noncompliant" in url_str


@pytest.mark.asyncio
async def test_list_managed_devices_clamps_oversized_limit():
    with respx.mock as router:
        _token(router)
        route = router.get(DEV).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            await list_managed_devices(gc, limit=5000)
    assert route.calls[0].request.url.params["$top"] == "100"  # clamped from 5000


@pytest.mark.asyncio
async def test_list_managed_devices_403_permission_finding():
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(
            return_value=httpx.Response(
                403, json={"error": {"message": "Forbidden"}}
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_managed_devices(gc)
    assert findings[0].finding_type.value == "posture"
    assert "DeviceManagementManagedDevices.Read.All" in findings[0].title


@pytest.mark.asyncio
async def test_get_managed_device_by_name():
    with respx.mock as router:
        _token(router)
        route = router.get(DEV).mock(
            return_value=httpx.Response(200, json={"value": [_device("PC-7")]})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_managed_device(gc, "PC-7")
    assert findings[0].entity.name == "PC-7"
    url_str = str(route.calls[0].request.url)
    assert "deviceName" in url_str and "PC-7" in url_str


@pytest.mark.asyncio
async def test_get_managed_device_escapes_a_quote_in_the_name():
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            await get_managed_device(gc, "o'brien-lap")
        params = _params(router, "/deviceManagement/managedDevices")
    assert params["$filter"] == "deviceName eq 'o''brien-lap'"


@pytest.mark.asyncio
async def test_get_managed_device_not_found():
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            findings = await get_managed_device(gc, "ghost")
    assert findings[0].finding_type.value == "posture"
    assert "no managed device" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_list_stale_devices_filters_by_cutoff():
    # Either side of the 30-day cutoff by a wide margin, so neither the test nor a
    # slow CI run can straddle the boundary.
    fresh = _device("FRESH", last_sync=_ago(1))
    stale = _device("OLD", last_sync=_ago(365))
    with respx.mock as router:
        _token(router)
        route = router.get(DEV).mock(
            return_value=httpx.Response(200, json={"value": [fresh, stale]})
        )
        async with GraphClient(CFG) as gc:
            findings = await list_stale_devices(gc, days=30)
    # managedDevices ignores $orderby on lastSyncDateTime but honors a server-side
    # $filter (confirmed live) — assert we push the cutoff to the server, not $orderby.
    query = str(route.calls.last.request.url)
    assert "lastSyncDateTime+le+" in query or "lastSyncDateTime%20le%20" in query
    assert "orderby" not in query
    # client-side cutoff check remains a defensive backstop
    names = [f.entity.name for f in findings]
    assert "OLD" in names and "FRESH" not in names


@pytest.mark.asyncio
async def test_get_compliance_summary_counts():
    summary = GRAPH + "/deviceManagement/deviceCompliancePolicyDeviceStateSummary"
    with respx.mock as router:
        _token(router)
        router.get(summary).mock(return_value=httpx.Response(200, json={
            "compliantDeviceCount": 40, "nonCompliantDeviceCount": 5,
            "inGracePeriodCount": 2, "unknownDeviceCount": 3, "errorDeviceCount": 0,
            "conflictDeviceCount": 0, "notApplicableDeviceCount": 1}))
        router.get(DEV).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            findings = await get_compliance_summary(gc)
    assert findings[0].finding_type.value == "posture"
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["devices_compliant"] == "40" and ev["devices_noncompliant"] == "5"
    assert ev["devices_total"]  # keys name the counted noun (devices), not bare
    assert findings[0].severity.value in ("low", "medium", "high")  # 5 noncompliant present
    # total = 40 + 5 + 2 + 3 + 0 + 0 = 50; pct = round(40/50*100) = 80
    assert findings[0].evidence[0].key == "headline"
    assert ev["headline"] == "80% compliant"


@pytest.mark.asyncio
async def test_list_compliance_policies_maps():
    with respx.mock as router:
        _token(router)
        router.get(CPOL).mock(return_value=httpx.Response(200, json={"value": [
            {"id": "p1", "displayName": "Win10 baseline",
             "description": "encryption required",
             "@odata.type": "#microsoft.graph.windows10CompliancePolicy"}]}))
        async with GraphClient(CFG) as gc:
            findings = await list_compliance_policies(gc)
    assert findings[0].entity.kind.value == "policy"
    assert "Win10 baseline" in findings[0].title


@pytest.mark.asyncio
async def test_list_configuration_profiles_maps():
    with respx.mock as router:
        _token(router)
        router.get(CONF).mock(return_value=httpx.Response(200, json={"value": [
            {"id": "c1", "displayName": "Disk encryption",
             "description": "BitLocker",
             "@odata.type": "#microsoft.graph.windows10GeneralConfiguration"}]}))
        async with GraphClient(CFG) as gc:
            findings = await list_configuration_profiles(gc)
    assert "Disk encryption" in findings[0].title


@pytest.mark.asyncio
async def test_list_compliance_policies_403_names_config_permission():
    with respx.mock as router:
        _token(router)
        router.get(CPOL).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await list_compliance_policies(gc)
    assert "DeviceManagementConfiguration.Read.All" in findings[0].title


@pytest.mark.asyncio
async def test_compliance_enum_closed():
    from f0_intune_mcp import server
    tools = {t.name: t for t in await server.mcp.list_tools()}
    enum = tools["list_managed_devices"].input_schema["properties"]["compliance"]["enum"]
    assert set(enum) == {"all", "compliant", "noncompliant", "ingraceperiod", "unknown"}


# ---------- truncation disclosure ----------

def _page(rows, count=None, next_link=False):
    page = {"value": rows}
    if count is not None:
        page["@odata.count"] = count
    if next_link:
        page["@odata.nextLink"] = GRAPH + "/next"
    return page


def _params(router, path):
    """Query params sent for the last call to `path` (call INSIDE the mock block)."""
    for call in reversed(router.calls):
        if path in str(call.request.url):
            return dict(call.request.url.params)
    raise AssertionError(f"no request captured for {path}")


@pytest.mark.asyncio
async def test_managed_devices_disclose_truncation_via_next_link():
    # Live-probed: managedDevices echoes the PAGE size in @odata.count (3 rows ->
    # count=3 on a tenant of over a thousand devices), so a count that equals what we fetched
    # must NOT be read as "that is everything". nextLink is the reliable signal.
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(return_value=httpx.Response(
            200, json=_page([_device("PC-1"), _device("PC-2")], count=2, next_link=True)))
        async with GraphClient(CFG) as gc:
            findings = await list_managed_devices(gc, limit=2)
        sent = _params(router, "/managedDevices")
    assert "more results available" in findings[-1].title
    # $count=true returns ZERO rows on this endpoint — never request it here.
    assert "$count" not in sent


@pytest.mark.asyncio
async def test_managed_devices_quiet_on_a_complete_page():
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(return_value=httpx.Response(
            200, json=_page([_device("PC-1")], count=1)))
        async with GraphClient(CFG) as gc:
            findings = await list_managed_devices(gc, limit=25)
    assert all("more results" not in f.title for f in findings)


@pytest.mark.asyncio
async def test_compliance_policies_trust_the_count_they_asked_for():
    # This endpoint never sends nextLink, and its $count IS the true total
    # (live-probed: 3 rows, count=9, and the tenant has 9 policies).
    with respx.mock as router:
        _token(router)
        router.get(CPOL).mock(return_value=httpx.Response(
            200, json=_page([{"id": "p1", "displayName": "P"}], count=9)))
        async with GraphClient(CFG) as gc:
            findings = await list_compliance_policies(gc, limit=1)
        sent = _params(router, "/deviceCompliancePolicies")
    assert sent.get("$count") == "true"
    assert "Showing 1 of 9" in findings[-1].title


@pytest.mark.asyncio
async def test_compliance_policies_quiet_when_the_count_fits():
    with respx.mock as router:
        _token(router)
        router.get(CPOL).mock(return_value=httpx.Response(
            200, json=_page([{"id": "p1", "displayName": "P"}], count=1)))
        async with GraphClient(CFG) as gc:
            findings = await list_compliance_policies(gc, limit=25)
    assert all("Showing" not in f.title for f in findings)


@pytest.mark.asyncio
async def test_configuration_profiles_ignore_a_page_echoing_count():
    # Live-probed: deviceConfigurations reports count=2 for a 2-row page of a
    # 28-profile tenant. Believing it would suppress a real truncation note, so
    # the tool neither requests nor reads the count here.
    with respx.mock as router:
        _token(router)
        router.get(CONF).mock(return_value=httpx.Response(
            200, json=_page([{"id": "c1", "displayName": "C"},
                             {"id": "c2", "displayName": "C2"}], count=2, next_link=True)))
        async with GraphClient(CFG) as gc:
            findings = await list_configuration_profiles(gc, limit=5)
        sent = _params(router, "/deviceConfigurations")
    assert "$count" not in sent
    assert "more results available" in findings[-1].title


@pytest.mark.asyncio
async def test_stale_devices_read_past_the_first_page_and_disclose_truncation():
    # The stale list is read whole (the platform cannot order it), so the next link is
    # followed and the note states how many stale devices there are.
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/next").mock(return_value=httpx.Response(
            200, json=_page([_device("OLD-3", last_sync="2019-01-01T00:00:00Z")])))
        router.get(DEV).mock(return_value=httpx.Response(
            200, json=_page([_device("OLD-1", last_sync="2020-01-01T00:00:00Z"),
                             _device("OLD-2", last_sync="2020-02-01T00:00:00Z")],
                            next_link=True)))
        async with GraphClient(CFG) as gc:
            findings = await list_stale_devices(gc, days=30, limit=2)
    assert [f.entity.name for f in findings[:2]] == ["OLD-3", "OLD-1"]   # longest out first
    assert findings[-1].title.startswith("Showing 2 of 3")


# ---- Phase 3 wave 2: fleet counts in the summary, gaps on each row, stale worst first ----

from f0_intune_mcp import tools as intune_tools  # noqa: E402

SUMMARY = GRAPH + "/deviceManagement/deviceCompliancePolicyDeviceStateSummary"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
SIX = {"compliantDeviceCount": 3, "nonCompliantDeviceCount": 2, "inGracePeriodCount": 0,
       "unknownDeviceCount": 0, "errorDeviceCount": 0, "conflictDeviceCount": 0}


def _at(days: int) -> str:
    """A Graph timestamp `days` before the fixed NOW these tests pass to the tools."""
    return (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _dev(name, *, os="Windows", compliance="compliant", encrypted=True, days=1,
         owner="company", dev_id=None):
    return {"id": dev_id or name.lower(), "deviceName": name, "operatingSystem": os,
            "osVersion": "1", "complianceState": compliance, "isEncrypted": encrypted,
            "managedDeviceOwnerType": owner, "lastSyncDateTime": _at(days),
            "userPrincipalName": "ada@corp.example"}


async def _summary(devices, *, dev_response=None, six=None):
    with respx.mock as router:
        _token(router)
        router.get(SUMMARY).mock(return_value=httpx.Response(200, json=six or SIX))
        router.get(DEV).mock(return_value=dev_response or httpx.Response(
            200, json={"value": devices}))
        async with GraphClient(CFG) as gc:
            findings = await get_compliance_summary(gc, now=NOW)
    assert len(findings) == 1
    return findings[0], {e.key: e.value for e in findings[0].evidence}


def test_gaps_rule_names_each_gap_in_a_fixed_order():
    cutoff = NOW - timedelta(days=30)
    worst = _dev("A", encrypted=False, days=90, compliance="noncompliant")
    assert intune_tools._gaps(worst, cutoff) == ("unencrypted", "stale", "noncompliant")
    assert intune_tools._gaps(_dev("B"), cutoff) == ()
    assert intune_tools._gaps(_dev("C", days=31), cutoff) == ("stale",)
    assert intune_tools._gaps(_dev("D", days=29), cutoff) == ()
    assert intune_tools._gaps(_dev("E", compliance="unknown"), cutoff) == ()


def test_linux_and_a_missing_value_are_encryption_not_reported_never_unencrypted():
    cutoff = NOW - timedelta(days=30)
    linux = _dev("L", os="Linux", encrypted=False)
    missing = _dev("M", encrypted=None)
    assert intune_tools._encryption(linux) == "not reported"
    assert intune_tools._encryption(missing) == "not reported"
    assert intune_tools._encryption(_dev("W", encrypted=False)) == "unencrypted"
    assert intune_tools._encryption(_dev("X", os="macOS", encrypted=True)) == "encrypted"
    assert "unencrypted" not in intune_tools._gaps(linux, cutoff)
    assert "unencrypted" not in intune_tools._gaps(missing, cutoff)


def test_a_sync_date_without_a_zone_is_read_as_utc_and_does_not_raise():
    cutoff = NOW - timedelta(days=30)
    d = _dev("N")
    d["lastSyncDateTime"] = "2020-01-01T00:00:00"
    assert intune_tools._gaps(d, cutoff) == ("stale",)
    d["lastSyncDateTime"] = "not a date"
    assert intune_tools._gaps(d, cutoff) == ()


@pytest.mark.asyncio
async def test_summary_counts_come_from_the_whole_device_list():
    devices = [
        _dev("W1", encrypted=False, days=90, compliance="noncompliant"),   # all three
        _dev("W2", encrypted=False, days=60),                               # unencrypted + stale
        _dev("W3", days=45, compliance="noncompliant"),                     # stale + noncompliant
        _dev("M1", os="macOS", encrypted=False),                            # unencrypted
        _dev("W4"),
    ]
    finding, ev = await _summary(devices)
    assert finding.evidence[0].key == "headline"          # the report reads the first pair
    assert ev["devices_total"] == "5" and ev["devices_noncompliant"] == "2"
    assert ev["device_list"] == "complete" and ev["devices_in_list"] == "5"
    assert ev["device_list_matches_compliance_counts"] == "yes"
    assert ev["stale_window_days"] == "30"
    assert ev["devices_stale"] == "3"
    assert ev["devices_unencrypted"] == "3"
    assert ev["unencrypted_by_os"] == "Windows: 2, macOS: 1"
    assert ev["devices_encryption_not_reported"] == "0"
    assert ev["stale_and_unencrypted"] == "2"
    assert ev["stale_and_noncompliant"] == "2"
    assert ev["unencrypted_and_noncompliant"] == "1"
    assert ev["all_three_gaps"] == "1"
    assert ev["devices_with_two_or_more_gaps"] == "3"
    assert ev["devices_without_sync_date"] == "0"
    assert "3 unencrypted, 3 stale" in finding.title
    assert finding.title.startswith("Intune device compliance: 3/5 compliant, 2 non-compliant")


@pytest.mark.asyncio
async def test_summary_puts_linux_under_not_reported_and_says_why():
    devices = [_dev("L1", os="Linux", encrypted=False), _dev("L2", os="linux", encrypted=False),
               _dev("W1", encrypted=False), _dev("W2")]
    _, ev = await _summary(devices)
    assert ev["devices_unencrypted"] == "1"
    assert ev["unencrypted_by_os"] == "Windows: 1"
    assert ev["devices_encryption_not_reported"] == "2"
    assert "Linux" in ev["encryption_note"]


@pytest.mark.asyncio
async def test_summary_counts_two_devices_with_one_name_as_two():
    devices = [_dev("SAME", encrypted=False, dev_id="id-1"),
               _dev("SAME", encrypted=False, dev_id="id-2")]
    _, ev = await _summary(devices)
    assert ev["devices_unencrypted"] == "2" and ev["devices_in_list"] == "2"


@pytest.mark.asyncio
async def test_summary_says_at_least_when_the_device_list_is_cut(monkeypatch):
    monkeypatch.setattr(intune_tools, "_DEVICE_CAP", 2)
    devices = [_dev("W1", encrypted=False, days=90), _dev("W2", encrypted=False), _dev("W3")]
    finding, ev = await _summary(devices)
    assert ev["device_list"] == "cut at 2 devices"
    assert ev["devices_in_list"] == "at least 2"
    assert ev["devices_unencrypted"] == "at least 2"
    assert ev["unencrypted_by_os"] == "Windows: at least 2"       # never an exact figure
    assert ev["device_list_matches_compliance_counts"] == "not checked"
    assert ev["devices_stale"] == "at least 1"
    assert ev["stale_and_unencrypted"] == "at least 1"
    assert ev["all_three_gaps"] == "at least 0"
    assert "at least 2 unencrypted" in finding.title
    assert ev["devices_total"] == "5"                     # the platform's own counts are whole


@pytest.mark.asyncio
async def test_summary_keeps_its_six_counts_when_the_device_list_cannot_be_read():
    finding, ev = await _summary([], dev_response=httpx.Response(400, json={"error": {
        "code": "BadRequest", "message": "no"}}))
    assert ev["devices_total"] == "5" and ev["devices_noncompliant"] == "2"
    assert ev["device_list"] == "not read (HTTP 400)"            # the status, never the message
    assert ev["device_list_matches_compliance_counts"] == "not checked"
    for key in ("devices_in_list", "devices_stale", "devices_unencrypted", "unencrypted_by_os",
                "devices_encryption_not_reported", "stale_and_unencrypted",
                "stale_and_noncompliant", "unencrypted_and_noncompliant", "all_three_gaps",
                "devices_with_two_or_more_gaps", "devices_without_sync_date"):
        assert ev[key] == "not read", key
    assert "unencrypted" not in finding.title             # no number, and no zero


@pytest.mark.asyncio
async def test_summary_keeps_its_six_counts_when_the_device_list_times_out():
    with respx.mock as router:
        _token(router)
        router.get(SUMMARY).mock(return_value=httpx.Response(200, json=SIX))
        router.get(DEV).mock(side_effect=httpx.ReadTimeout("slow"))
        async with GraphClient(CFG) as gc:
            findings = await get_compliance_summary(gc, now=NOW)
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["devices_total"] == "5" and ev["devices_unencrypted"] == "not read"
    assert ev["device_list"] == "not read (timeout)"


def test_false_on_an_os_other_than_linux_is_unencrypted():
    # Only Linux is known to report false by default; hiding another platform's false
    # would hide a real gap, and unencrypted_by_os names the platform either way.
    assert intune_tools._encryption(_dev("I", os="iPadOS", encrypted=False)) == "unencrypted"
    assert intune_tools._encryption(_dev("C", os="ChromeOS", encrypted=False)) == "unencrypted"


@pytest.mark.asyncio
async def test_summary_names_three_operating_systems_and_sums_the_rest():
    devices = ([_dev(f"W{i}", encrypted=False) for i in range(4)]
               + [_dev(f"M{i}", os="macOS", encrypted=False) for i in range(3)]
               + [_dev(f"A{i}", os="Android", encrypted=False) for i in range(2)]
               + [_dev("I1", os="iOS", encrypted=False), _dev("P1", os="iPadOS", encrypted=False)])
    _, ev = await _summary(devices)
    assert ev["unencrypted_by_os"] == "Windows: 4, macOS: 3, Android: 2, other: 2"
    assert ev["devices_unencrypted"] == "11"


@pytest.mark.asyncio
async def test_summary_reads_past_the_first_page_of_devices():
    nxt = DEV + "?$skiptoken=abc"
    with respx.mock as router:
        _token(router)
        router.get(SUMMARY).mock(return_value=httpx.Response(200, json=SIX))
        router.get(url=nxt).mock(return_value=httpx.Response(
            200, json={"value": [_dev("W2", encrypted=False)]}))
        router.get(DEV).mock(return_value=httpx.Response(200, json={
            "value": [_dev("W1", encrypted=False)], "@odata.nextLink": nxt}))
        async with GraphClient(CFG) as gc:
            findings = await get_compliance_summary(gc, now=NOW)
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["devices_unencrypted"] == "2" and ev["device_list"] == "complete"


@pytest.mark.asyncio
async def test_summary_evidence_keys_are_the_same_whatever_the_fleet_holds():
    _, full = await _summary([_dev("W1", encrypted=False, days=90)])
    _, empty = await _summary([])
    assert list(full) == list(empty)
    assert empty["unencrypted_by_os"] == "none" and empty["devices_stale"] == "0"


@pytest.mark.asyncio
async def test_device_row_names_its_gaps_and_linux_reads_not_reported():
    devices = [_dev("W1", encrypted=False, days=90, compliance="noncompliant"),
               _dev("L1", os="Linux", encrypted=False), _dev("W2")]
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(return_value=httpx.Response(200, json={"value": devices}))
        async with GraphClient(CFG) as gc:
            findings = await list_managed_devices(gc, now=NOW)
    ev = [{e.key: e.value for e in f.evidence} for f in findings]
    assert ev[0]["gaps"] == "unencrypted, stale, noncompliant" and ev[0]["encrypted"] == "False"
    assert ev[1]["gaps"] == "none" and ev[1]["encrypted"] == "not reported"
    assert ev[2]["gaps"] == "none" and ev[2]["encrypted"] == "True"


async def _stale(devices, *, limit=25, days=30, response=None):
    with respx.mock as router:
        _token(router)
        route = router.get(DEV).mock(return_value=response or httpx.Response(
            200, json={"value": devices}))
        async with GraphClient(CFG) as gc:
            findings = await list_stale_devices(gc, days=days, limit=limit, now=NOW)
    return findings, route


@pytest.mark.asyncio
async def test_stale_devices_come_back_worst_first():
    devices = [
        _dev("S-ONLY-OLD", days=400),
        _dev("SN", days=50, compliance="noncompliant"),
        _dev("US-PERSONAL", encrypted=False, days=300, owner="personal"),
        _dev("US-COMPANY-NEWER", encrypted=False, days=40),
        _dev("US-COMPANY-OLDER", encrypted=False, days=80),
        _dev("ALL-THREE", encrypted=False, days=35, compliance="noncompliant"),
        _dev("LINUX", os="Linux", encrypted=False, days=500),
    ]
    findings, _ = await _stale(devices)
    assert [f.entity.name for f in findings] == [
        "ALL-THREE",            # three gaps
        "US-COMPANY-OLDER",     # unencrypted + stale, company, longest since sync
        "US-COMPANY-NEWER",
        "US-PERSONAL",          # personal after company
        "SN",                   # stale + noncompliant after unencrypted + stale
        "LINUX",                # one gap: encryption not reported is not a gap; oldest first
        "S-ONLY-OLD",
    ]
    gaps = {f.entity.name: {e.key: e.value for e in f.evidence}["gaps"] for f in findings}
    assert gaps["ALL-THREE"] == "unencrypted, stale, noncompliant"
    assert gaps["LINUX"] == "stale"
    assert all(f.title.startswith("Stale device ") for f in findings)


@pytest.mark.asyncio
async def test_stale_note_states_the_total_when_the_page_is_cut_by_limit():
    devices = [_dev(f"OLD-{i}", days=40 + i) for i in range(5)]
    findings, _ = await _stale(devices, limit=2)
    assert len(findings) == 3
    note = {e.key: e.value for e in findings[-1].evidence}
    assert note["part"] == "note" and note["shown"] == "2" and note["total"] == "5"
    # the two shown are the two longest out of contact
    assert [f.entity.name for f in findings[:2]] == ["OLD-4", "OLD-3"]


@pytest.mark.asyncio
async def test_stale_list_has_no_note_when_every_stale_device_is_shown():
    findings, _ = await _stale([_dev("OLD", days=90), _dev("FRESH", days=1)])
    assert [f.entity.name for f in findings] == ["OLD"]


@pytest.mark.asyncio
async def test_stale_note_has_no_total_when_the_platform_list_is_cut(monkeypatch):
    monkeypatch.setattr(intune_tools, "_DEVICE_CAP", 3)
    devices = [_dev(f"OLD-{i}", days=40 + i) for i in range(5)]
    findings, _ = await _stale(devices, limit=2)
    note = {e.key: e.value for e in findings[-1].evidence}
    assert note["part"] == "note" and "total" not in note
    assert "more results available" in findings[-1].title


@pytest.mark.asyncio
async def test_stale_uses_the_callers_window_for_the_stale_gap():
    findings, route = await _stale([_dev("W", days=10)], days=7)
    assert [f.entity.name for f in findings] == ["W"]
    assert {e.key: e.value for e in findings[0].evidence}["gaps"] == "stale"
    query = str(route.calls.last.request.url)
    assert "lastSyncDateTime" in query and "orderby" not in query


@pytest.mark.asyncio
async def test_summary_stops_reading_devices_at_the_cap(monkeypatch):
    # Cap 4 at 2 a request: two list requests and no third, though a next link is offered.
    monkeypatch.setattr(intune_tools, "_DEVICE_CAP", 4)
    monkeypatch.setattr(intune_tools, "_DEVICE_PAGE", 2)
    page2, page3 = DEV + "?$skiptoken=2", DEV + "?$skiptoken=3"
    with respx.mock as router:
        _token(router)
        router.get(SUMMARY).mock(return_value=httpx.Response(200, json=SIX))
        third = router.get(url=page3).mock(return_value=httpx.Response(
            200, json={"value": [_dev("W5", encrypted=False)]}))
        second = router.get(url=page2).mock(return_value=httpx.Response(200, json={
            "value": [_dev("W3", encrypted=False), _dev("W4")], "@odata.nextLink": page3}))
        first = router.get(DEV).mock(return_value=httpx.Response(200, json={
            "value": [_dev("W1", encrypted=False), _dev("W2")], "@odata.nextLink": page2}))
        async with GraphClient(CFG) as gc:
            findings = await get_compliance_summary(gc, now=NOW)
    assert first.call_count == 1 and second.call_count == 1 and third.call_count == 0
    assert "top=2" in str(first.calls.last.request.url).replace("%24", "")
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["device_list"] == "cut at 4 devices"
    assert ev["devices_unencrypted"] == "at least 2"


# ---- from the whole-branch review ----

@pytest.mark.asyncio
async def test_summary_says_when_the_device_list_and_the_compliance_counts_disagree():
    # The platform's own counts say five devices; the list came back whole with three.
    devices = [_dev("W1", encrypted=False), _dev("W2", compliance="noncompliant"),
               _dev("W3", compliance="noncompliant")]
    finding, ev = await _summary(devices)
    assert ev["device_list"] == "complete" and ev["devices_in_list"] == "3"
    assert ev["device_list_matches_compliance_counts"] == "no"
    assert "differs from the compliance counts" in finding.title


@pytest.mark.asyncio
async def test_summary_says_no_match_when_only_the_noncompliant_counts_disagree():
    # Five devices on both sides, but the list holds three non-compliant where the
    # platform's count says two.
    devices = [_dev(f"N{i}", compliance="noncompliant") for i in range(3)] + [
        _dev("C1"), _dev("C2")]
    _, ev = await _summary(devices)
    assert ev["devices_in_list"] == "5" and ev["devices_noncompliant"] == "2"
    assert ev["device_list_matches_compliance_counts"] == "no"


@pytest.mark.asyncio
async def test_an_empty_device_list_beside_nonzero_counts_is_not_a_clean_zero():
    finding, ev = await _summary([])
    assert ev["devices_total"] == "5" and ev["devices_in_list"] == "0"
    assert ev["device_list_matches_compliance_counts"] == "no"
    assert "0 unencrypted, 0 stale" not in finding.title.split("differs")[0]
    assert "differs from the compliance counts" in finding.title


@pytest.mark.asyncio
async def test_summary_reads_not_read_when_a_later_page_of_devices_fails():
    nxt = DEV + "?$skiptoken=abc"
    with respx.mock as router:
        _token(router)
        router.get(SUMMARY).mock(return_value=httpx.Response(200, json=SIX))
        router.get(url=nxt).mock(return_value=httpx.Response(403, json={"error": {
            "code": "Forbidden", "message": "W1 denied"}}))
        router.get(DEV).mock(return_value=httpx.Response(200, json={
            "value": [_dev("W1", encrypted=False)], "@odata.nextLink": nxt}))
        async with GraphClient(CFG) as gc:
            findings = await get_compliance_summary(gc, now=NOW)
    ev = {e.key: e.value for e in findings[0].evidence}
    # the first page is not presented as the fleet
    assert ev["device_list"] == "not read (HTTP 403)"
    assert ev["devices_unencrypted"] == "not read" and ev["devices_in_list"] == "not read"
    assert "W1" not in " ".join(ev.values())


@pytest.mark.asyncio
@pytest.mark.parametrize("days", [0, -5])
async def test_stale_days_below_one_is_read_as_one(days):
    findings, route = await _stale([_dev("TWO-DAYS", days=2), _dev("TODAY", days=0)], days=days)
    assert [f.entity.name for f in findings] == ["TWO-DAYS"]
    cutoff = (NOW - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert cutoff.replace(":", "%3A") in str(route.calls.last.request.url)


@pytest.mark.asyncio
async def test_stale_days_too_large_is_bounded_not_an_error():
    findings, route = await _stale([_dev("OLD", days=4000), _dev("YOUNGER", days=3000)],
                                   days=10**6)
    assert [f.entity.name for f in findings] == ["OLD"]


@pytest.mark.asyncio
async def test_get_managed_device_row_carries_its_gaps():
    with respx.mock as router:
        _token(router)
        router.get(DEV).mock(return_value=httpx.Response(200, json={"value": [
            _device("PC-9", compliance="noncompliant", encrypted=False)]}))
        async with GraphClient(CFG) as gc:
            findings = await get_managed_device(gc, "PC-9")
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["gaps"] == "unencrypted, noncompliant"
