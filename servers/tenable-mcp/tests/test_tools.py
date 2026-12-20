"""Contract tests for the Tenable tools.

Tools take a thin async client; tests pass a fake client (no HTTP / network).
Real Tenable field names are validated by the live smoke test (recipe step 9).
"""
from __future__ import annotations

import inspect

import pytest
from f0_tenable_mcp import tools
from f0_tenable_mcp.client import TenableError
from f0_tenable_mcp.errors import map_tenable_error


class FakeClient:
    """Fake async client: canned responses by path prefix, or a configured error."""

    def __init__(self, responses=None, raise_on=None):
        self._responses = responses or {}
        self._raise = raise_on or {}
        self.calls: list[tuple[str, dict]] = []

    async def get(self, path, params=None):
        self.calls.append((path, params or {}))
        # Longest-prefix-first so e.g. "/workbenches/assets/<uuid>/vulnerabilities"
        # matches its own canned response rather than the shorter "/workbenches/assets".
        for p, err in sorted(self._raise.items(), key=lambda kv: -len(kv[0])):
            if path.startswith(p):
                raise err
        for p, resp in sorted(self._responses.items(), key=lambda kv: -len(kv[0])):
            if path.startswith(p):
                return resp
        return {}


def test_map_tenable_error_403_permission():
    f = map_tenable_error(TenableError(403, "forbidden"), "Tenable vulnerabilities")
    assert f is not None
    assert f.finding_type.value == "posture"
    assert "Tenable vulnerabilities" in f.title


def test_map_tenable_error_429_rate_limited():
    f = map_tenable_error(TenableError(429, "slow down"), "Tenable assets")
    assert f is not None and "Rate limited" in f.title


def test_map_tenable_error_502_unavailable():
    f = map_tenable_error(TenableError(503, "bad gateway"), "Tenable scans")
    assert f is not None and "unavailable" in f.title.lower()


def test_map_tenable_error_unknown_returns_none():
    assert map_tenable_error(ValueError("nope"), "x") is None
    assert map_tenable_error(TenableError(418, "teapot"), "x") is None


def test_tenable_error_redacts_message():
    e = TenableError(401, "Authorization: Bearer Tenable_SuperLongSecretToken_12345")
    assert "Tenable_SuperLongSecretToken_12345" not in str(e) or "«redacted»" in str(e)


# Shapes mirror the live Workbenches /vulnerabilities response: rows carry
# cvss3_base_score / cvss_base_score (NOT vpr_score), and no CVE field (CVEs are
# only on the per-plugin /info endpoint). Validated live 2026-07-13.
_VULNS = {"vulnerabilities": [
    {"plugin_id": 19506, "plugin_name": "SSL cert", "severity": 4, "count": 12,
     "cvss3_base_score": 9.1, "cvss_base_score": 8.8},
    {"plugin_id": 11219, "plugin_name": "Open port", "severity": 1, "count": 40,
     "cvss_base_score": 2.0},
]}


@pytest.mark.asyncio
async def test_get_vulnerability_summary_counts_by_severity():
    tio = FakeClient(responses={"/workbenches/vulnerabilities": _VULNS})
    findings = await tools.get_vulnerability_summary(tio)
    f = findings[0]
    assert f.finding_type.value == "posture"
    assert f.severity.value == "critical"  # worst present (sev 4)
    # evidence carries per-severity instance counts
    ev = {e.key: e.value for e in f.evidence}
    assert ev["critical"] == "12" and ev["low"] == "40"
    assert f.evidence[0].key == "headline"
    assert ev["headline"] == "12 critical"


@pytest.mark.asyncio
async def test_list_top_vulnerabilities_filters_and_sorts():
    tio = FakeClient(responses={"/workbenches/vulnerabilities": _VULNS})
    findings = await tools.list_top_vulnerabilities(tio, severity_min="high", limit=10)
    # only the critical plugin passes severity_min=high; low one is filtered out
    assert len(findings) == 1
    assert findings[0].severity.value == "critical"
    # list rows carry no CVE (CVEs are on the /info endpoint); only the plugin ref
    assert findings[0].references[0].type == "tenable_plugin"
    assert findings[0].references[0].id == "19506"
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["affected_hosts"] == "12"
    assert ev["cvss"] == "9.1"  # CVSSv3 preferred over v2


@pytest.mark.asyncio
async def test_list_assets_maps_host_entities():
    tio = FakeClient(responses={"/workbenches/assets": {"assets": [
        {"id": "abc", "fqdn": ["web-01.corp"], "ipv4": ["10.0.0.5"],
         "last_seen": "2026-07-01T00:00:00Z"},
    ]}})
    findings = await tools.list_assets(tio, limit=5)
    assert findings[0].entity.kind.value == "host"
    assert findings[0].entity.name == "web-01.corp"


def test_list_assets_has_no_severity_min_param():
    assert "severity_min" not in inspect.signature(tools.list_assets).parameters


@pytest.mark.asyncio
async def test_list_assets_finds_hostname_beyond_page_and_fetches_unbounded():
    tio = FakeClient(responses={"/workbenches/assets": {"assets": [
        {"id": "1", "fqdn": ["a.corp"]},
        {"id": "2", "fqdn": ["b.corp"]},
        {"id": "3", "fqdn": ["web-01.corp"]},
    ]}})
    findings = await tools.list_assets(tio, hostname="web-01", limit=1)
    assert len(findings) == 1 and findings[0].entity.name == "web-01.corp"
    # unbounded fetch when hostname set: no limit param
    assert tio.calls[0][1] == {}


@pytest.mark.asyncio
async def test_list_top_vulnerabilities_tolerates_string_severity():
    tio = FakeClient(responses={"/workbenches/vulnerabilities": {"vulnerabilities": [
        {"plugin_id": 1, "plugin_name": "x", "severity": "critical", "count": 1,
         "cvss3_base_score": "n/a"},
    ]}})
    findings = await tools.list_top_vulnerabilities(tio, severity_min="high")
    assert len(findings) == 1 and findings[0].severity.value == "critical"


@pytest.mark.asyncio
async def test_list_top_vulnerabilities_permission_error_is_graceful():
    tio = FakeClient(raise_on={"/workbenches/vulnerabilities": TenableError(403, "forbidden")})
    findings = await tools.list_top_vulnerabilities(tio)
    assert len(findings) == 1 and findings[0].finding_type.value == "posture"


_UUID = "12345678-1234-1234-1234-1234567890ab"


@pytest.mark.asyncio
async def test_get_asset_vulnerabilities_uuid_direct():
    tio = FakeClient(responses={
        f"/workbenches/assets/{_UUID}/vulnerabilities": {"vulnerabilities": [
            {"plugin_id": 19506, "plugin_name": "SSL cert", "severity": 4, "count": 1,
             "cves": ["CVE-2021-1234"]},
        ]},
    })
    findings = await tools.get_asset_vulnerabilities(tio, _UUID)
    assert findings[0].entity.kind.value == "host"
    assert findings[0].severity.value == "critical"
    # went straight to the uuid endpoint, no asset search
    assert any(_UUID in c[0] for c in tio.calls)


@pytest.mark.asyncio
async def test_get_asset_vulnerabilities_resolves_hostname():
    tio = FakeClient(responses={
        "/workbenches/assets": {"assets": [
            {"id": _UUID, "fqdn": ["web-01.corp"], "ipv4": ["10.0.0.5"]}]},
        f"/workbenches/assets/{_UUID}/vulnerabilities": {"vulnerabilities": [
            {"plugin_id": 11219, "plugin_name": "x", "severity": 3, "count": 2}]},
    })
    findings = await tools.get_asset_vulnerabilities(tio, "web-01", severity_min="high")
    assert findings and findings[0].severity.value == "high"


@pytest.mark.asyncio
async def test_get_asset_vulnerabilities_no_match_is_graceful():
    tio = FakeClient(responses={"/workbenches/assets": {"assets": []}})
    findings = await tools.get_asset_vulnerabilities(tio, "ghost-host")
    assert len(findings) == 1
    assert findings[0].finding_type.value == "posture"
    assert "ghost-host" in findings[0].title


def _uid(n: int) -> str:
    return f"00000000-0000-0000-0000-{n:012d}"


def _asset_client(assets, vulns_for=None):
    """Fake client with the given assets; each asset has one high vulnerability."""
    responses = {"/workbenches/assets": {"assets": assets}}
    for a in assets:
        responses[f"/workbenches/assets/{a['id']}/vulnerabilities"] = {"vulnerabilities": [
            {"plugin_id": 1, "plugin_name": f"vuln-of-{a['id']}", "severity": 3, "count": 1}]}
    return FakeClient(responses=responses)


@pytest.mark.asyncio
async def test_exact_host_wins_over_a_longer_name():
    decoy = {"id": _uid(3), "fqdn": ["xweb-01.corp.example"], "ipv4": ["10.0.0.30"]}
    longer = {"id": _uid(2), "fqdn": ["web-010.corp.example"], "ipv4": ["10.0.0.20"]}
    exact = {"id": _uid(1), "fqdn": ["web-01.corp.example"], "ipv4": ["10.0.0.10"]}
    tio = _asset_client([decoy, longer, exact])
    findings = await tools.get_asset_vulnerabilities(tio, "web-01.corp.example")
    assert len(findings) == 1
    assert findings[0].title == f"Tenable: vuln-of-{_uid(1)} on web-01.corp.example"
    assert findings[0].entity.id == _uid(1)


@pytest.mark.asyncio
async def test_tie_on_the_whole_name_asks_and_tells_the_assets_apart():
    tio = _asset_client([
        {"id": _uid(1), "fqdn": ["web-01.corp.example"], "ipv4": ["10.0.0.1"]},
        {"id": _uid(2), "fqdn": ["web-01.corp.example"], "ipv4": ["10.0.0.2"]},
    ])
    findings = await tools.get_asset_vulnerabilities(tio, "web-01.corp.example")
    assert len(findings) == 1
    cands = next(e.value for e in findings[0].evidence if e.key == "candidates")
    assert cands == f"web-01.corp.example ({_uid(1)}), web-01.corp.example ({_uid(2)})"
    assert "or the id in brackets" in findings[0].recommended_action.summary
    assert not any(c[0].endswith("/vulnerabilities") for c in tio.calls)


@pytest.mark.asyncio
async def test_tie_on_the_short_name_asks_and_keeps_distinct_names_bare():
    tio = _asset_client([
        {"id": _uid(1), "fqdn": ["web-01.east.example"], "ipv4": []},
        {"id": _uid(2), "fqdn": ["web-01.west.example"], "ipv4": []},
    ])
    findings = await tools.get_asset_vulnerabilities(tio, "web-01")
    assert len(findings) == 1
    cands = next(e.value for e in findings[0].evidence if e.key == "candidates")
    assert cands == "web-01.east.example, web-01.west.example"
    assert not any(c[0].endswith("/vulnerabilities") for c in tio.calls)


@pytest.mark.asyncio
async def test_short_name_matches_the_fqdn():
    longer = {"id": _uid(2), "fqdn": ["web-010.corp.example"], "ipv4": ["10.0.0.20"]}
    exact = {"id": _uid(1), "fqdn": ["web-01.corp.example"], "ipv4": ["10.0.0.10"]}
    tio = _asset_client([longer, exact])
    findings = await tools.get_asset_vulnerabilities(tio, "web-01")
    assert len(findings) == 1
    assert findings[0].entity.id == _uid(1)


@pytest.mark.asyncio
async def test_exact_ip_is_not_a_prefix_match():
    wide = {"id": _uid(1), "fqdn": [], "ipv4": ["10.0.0.12"]}
    narrow = {"id": _uid(2), "fqdn": [], "ipv4": ["10.0.0.1"]}
    tio = _asset_client([wide, narrow])
    findings = await tools.get_asset_vulnerabilities(tio, "10.0.0.1")
    assert len(findings) == 1
    assert findings[0].entity.id == _uid(2)


@pytest.mark.asyncio
async def test_unique_substring_still_matches():
    tio = _asset_client([
        {"id": _uid(1), "fqdn": ["sql-db-east-3.corp.example"], "ipv4": ["10.0.1.3"]},
        {"id": _uid(2), "fqdn": ["app-01.corp.example"], "ipv4": ["10.0.1.4"]},
    ])
    findings = await tools.get_asset_vulnerabilities(tio, "db-east")
    assert len(findings) == 1
    assert findings[0].entity.id == _uid(1)


@pytest.mark.asyncio
async def test_several_candidates_ask_instead_of_guessing():
    assets = [{"id": _uid(i), "fqdn": [f"web-{i:02d}.corp.example"], "ipv4": []}
              for i in range(1, 8)]
    tio = _asset_client(assets)
    findings = await tools.get_asset_vulnerabilities(tio, "web")
    assert len(findings) == 1
    f = findings[0]
    assert f.finding_type.value == "posture"
    assert f.severity.value == "info"
    no_match = (await tools.get_asset_vulnerabilities(_asset_client([]), "ghost"))[0]
    assert f.entity == no_match.entity
    assert "7 assets match 'web'" in f.title
    cands = next(e.value for e in f.evidence if e.key == "candidates")
    assert len(cands.split(", ")) == 5
    assert not any(c[0].endswith("/vulnerabilities") for c in tio.calls)
    # distinct names print no id, so the action must not point at one
    action = f.recommended_action.summary
    assert "host name or IP address" in action and "from `candidates`" in action
    assert "id" not in action.lower().replace("candidates", "")


@pytest.mark.asyncio
async def test_findings_name_the_matched_asset():
    tio = _asset_client([
        {"id": _uid(1), "fqdn": ["web-01.corp.example"], "ipv4": ["10.0.0.10"]}])
    findings = await tools.get_asset_vulnerabilities(tio, "web-01")
    assert findings
    for f in findings:
        assert f.entity.name == "web-01.corp.example"
        assert f.title.endswith("on web-01.corp.example")


@pytest.mark.asyncio
async def test_no_match_is_unchanged():
    tio = _asset_client([{"id": _uid(1), "fqdn": ["web-01.corp.example"], "ipv4": []}])
    findings = await tools.get_asset_vulnerabilities(tio, "ghost-host")
    assert len(findings) == 1
    assert findings[0].finding_type.value == "posture"
    assert findings[0].title == "Tenable: no asset matches 'ghost-host'"


@pytest.mark.asyncio
async def test_get_vulnerability_info_maps_detail():
    # Live /info shape: cvss under risk_information, CVEs under reference_information,
    # vpr at top level. Validated live 2026-07-13.
    tio = FakeClient(responses={"/workbenches/vulnerabilities/19506/info": {"info": {
        "plugin_details": {"name": "SSL cert", "severity": 4},
        "description": "the desc", "solution": "patch it",
        "risk_information": {"cvss3_base_score": "6.5", "cvss_base_score": "7.5"},
        "vpr": {"score": 9.1},
        "reference_information": [{"name": "cve", "values": ["CVE-2021-1234"]}]}}})
    findings = await tools.get_vulnerability_info(tio, "19506")
    f = findings[0]
    assert f.finding_type.value == "misconfig"
    ev = {e.key: e.value for e in f.evidence}
    assert "patch it" in ev["solution"]
    assert ev["cvss"] == "6.5" and ev["vpr"] == "9.1"
    assert f.references[0].id == "CVE-2021-1234"


@pytest.mark.asyncio
async def test_list_scans_maps_status():
    tio = FakeClient(responses={"/scans": {"scans": [
        {"id": 7, "name": "Weekly", "status": "completed",
         "last_modification_date": 1783900000}]}})
    findings = await tools.list_scans(tio, limit=5)
    assert findings[0].title.startswith("Tenable scan")
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["status"] == "completed"
    # last_run is converted from a unix epoch to ISO (so a model can judge freshness)
    assert "T" in ev["last_run"] and ev["last_run"].endswith("Z")
    assert ev["last_run"] != "1783900000"


_OUTPUTS = {"outputs": [{"states": [{"results": [
    {"assets": [
        {"id": "uuid-1", "hostname": "web-01", "ipv4": ["10.0.0.1"],
         "last_seen": "2026-01-01T00:00:00Z"},
        {"id": "uuid-2", "hostname": "web-02", "ipv4": ["10.0.0.2"]},
    ]},
    {"assets": [{"id": "uuid-1", "hostname": "web-01"}]},  # duplicate of uuid-1
]}]}]}


@pytest.mark.asyncio
async def test_list_vulnerability_assets_maps_hosts_and_dedupes():
    tio = FakeClient(responses={"/workbenches/vulnerabilities/172179/outputs": _OUTPUTS})
    findings = await tools.list_vulnerability_assets(tio, "172179", limit=25)
    hosts = [f for f in findings if f.entity and f.entity.kind.value == "host"]
    assert len(hosts) == 2  # uuid-1 deduped
    assert "web-01" in hosts[0].title
    assert "affected by plugin 172179" in hosts[0].title


@pytest.mark.asyncio
async def test_list_vulnerability_assets_no_assets_is_graceful():
    tio = FakeClient(responses={"/workbenches/vulnerabilities/999/outputs": {"outputs": []}})
    findings = await tools.list_vulnerability_assets(tio, "999")
    assert "no affected assets" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_list_vulnerability_assets_truncates_with_note():
    many = {"outputs": [{"states": [{"results": [{"assets": [
        {"id": f"u{i}", "hostname": f"h{i}"} for i in range(30)]}]}]}]}
    tio = FakeClient(responses={"/workbenches/vulnerabilities/1/outputs": many})
    findings = await tools.list_vulnerability_assets(tio, "1", limit=10)
    hosts = [f for f in findings if f.entity and f.entity.kind.value == "host"]
    assert len(hosts) == 10
    assert any("Showing 10 of 30" in f.title for f in findings)


@pytest.mark.asyncio
async def test_list_vulnerability_assets_permission_error_is_graceful():
    tio = FakeClient(raise_on={
        "/workbenches/vulnerabilities/1/outputs": TenableError(403, "forbidden")})
    findings = await tools.list_vulnerability_assets(tio, "1")
    assert findings[0].finding_type.value == "posture"


@pytest.mark.asyncio
async def test_list_vulnerability_assets_malformed_shape_never_raises():
    # Live /outputs shape is validated later (recipe step 9); a wrong-typed payload
    # must degrade to a graceful "no assets" finding, never raise (Critical Rule 4).
    malformed = {"outputs": [
        "not-a-dict",
        {"states": [{"results": {"unexpected": "dict-not-list"}}]},
        {"states": [{"results": [{"assets": ["also-not-a-dict"]}]}]},
    ]}
    tio = FakeClient(responses={"/workbenches/vulnerabilities/1/outputs": malformed})
    findings = await tools.list_vulnerability_assets(tio, "1")
    assert "no affected assets" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_server_registers_eight_tools():
    from f0_tenable_mcp import server
    names = {t.name for t in await server.mcp.list_tools()}
    assert names == {
        "get_vulnerability_summary", "list_top_vulnerabilities", "list_assets",
        "get_asset_vulnerabilities", "get_vulnerability_info", "list_vulnerability_assets",
        "list_scans", "get_cryptography_exposure",
    }


@pytest.mark.asyncio
async def test_severity_min_enum_closed():
    from f0_tenable_mcp import server
    tools_by_name = {t.name: t for t in await server.mcp.list_tools()}
    for name in ("list_top_vulnerabilities", "get_asset_vulnerabilities"):
        enum = tools_by_name[name].input_schema["properties"]["severity_min"]["enum"]
        assert set(enum) == {"low", "medium", "high", "critical"}


@pytest.mark.asyncio
async def test_list_top_vulnerabilities_bogus_severity_min_is_graceful():
    # Tools-layer keeps its floor even though the wrapper now advertises an enum
    # (a lenient client bypassing the schema must not crash).
    tio = FakeClient(responses={"/workbenches/vulnerabilities": _VULNS})
    findings = await tools.list_top_vulnerabilities(tio, severity_min="bogus")
    assert findings  # did not raise; degraded to the default floor


@pytest.mark.asyncio
async def test_get_asset_vulnerabilities_bogus_severity_min_is_graceful():
    tio = FakeClient(responses={
        f"/workbenches/assets/{_UUID}/vulnerabilities": {"vulnerabilities": [
            {"plugin_id": 19506, "plugin_name": "SSL cert", "severity": 4, "count": 1,
             "cves": ["CVE-2021-1234"]},
        ]},
    })
    findings = await tools.get_asset_vulnerabilities(tio, _UUID, severity_min="bogus")
    assert findings  # did not raise; degraded to the default floor


# ---------- truncation disclosure + scan ordering ----------

@pytest.mark.asyncio
async def test_top_vulnerabilities_disclose_what_was_cut():
    rows = [{"plugin_id": i, "plugin_name": f"V{i}", "severity": 4, "count": 1}
            for i in range(30)]
    tio = FakeClient({"/workbenches/vulnerabilities": {"vulnerabilities": rows}})
    findings = await tools.list_top_vulnerabilities(tio, limit=5)
    assert "Showing 5 of 30" in findings[-1].title


@pytest.mark.asyncio
async def test_no_note_when_everything_fits():
    rows = [{"plugin_id": 1, "plugin_name": "V", "severity": 4, "count": 1}]
    tio = FakeClient({"/workbenches/vulnerabilities": {"vulnerabilities": rows}})
    findings = await tools.list_top_vulnerabilities(tio, limit=10)
    assert all("Showing" not in f.title for f in findings)


@pytest.mark.asyncio
async def test_list_assets_warns_on_a_full_server_bounded_page():
    # Without a hostname the API bounds the page, so the pool size is unknown.
    # Tenable's own `total` cannot fill the gap: ?limit=10 reports 580 while an
    # unbounded fetch returns 314 assets with total=314 (live-probed), so
    # quoting it would contradict what the tool itself returns.
    assets = [{"id": f"a{i}", "fqdn": [f"host{i}.corp.local"]} for i in range(10)]
    tio = FakeClient({"/workbenches/assets": {"assets": assets, "total": 580}})
    findings = await tools.list_assets(tio, limit=10)
    assert "more results available" in findings[-1].title
    assert "580" not in findings[-1].title


@pytest.mark.asyncio
async def test_list_assets_quiet_on_a_partial_page():
    assets = [{"id": f"a{i}", "fqdn": [f"host{i}.corp.local"]} for i in range(3)]
    tio = FakeClient({"/workbenches/assets": {"assets": assets, "total": 580}})
    findings = await tools.list_assets(tio, limit=25)
    assert all("more results" not in f.title for f in findings)


@pytest.mark.asyncio
async def test_list_assets_counts_every_hostname_match():
    # With a hostname the whole workbench is fetched and filtered here, so the
    # match count is known exactly.
    assets = [{"id": f"a{i}", "fqdn": [f"web{i}.corp.local"]} for i in range(40)]
    assets += [{"id": "z", "fqdn": ["printer.corp.local"]}]
    tio = FakeClient({"/workbenches/assets": {"assets": assets}})
    findings = await tools.list_assets(tio, hostname="web", limit=10)
    assert "Showing 10 of 40" in findings[-1].title


@pytest.mark.asyncio
async def test_list_assets_total_reflects_the_hostname_filter():
    assets = [{"id": f"a{i}", "fqdn": [f"host{i}.corp.local"]} for i in range(40)]
    assets += [{"id": "z", "fqdn": ["printer.corp.local"]}]
    tio = FakeClient({"/workbenches/assets": {"assets": assets}})
    findings = await tools.list_assets(tio, hostname="printer", limit=10)
    assert len(findings) == 1  # one match, nothing cut, so no note
    assert "printer" in findings[0].title


@pytest.mark.asyncio
async def test_list_scans_returns_the_most_recent_first():
    # /scans comes back unordered, so "recent scans" was whatever the API listed
    # first. Scans with no last_modification_date must sort last, not crash.
    scans = [
        {"id": 1, "name": "old", "status": "completed", "last_modification_date": 1000},
        {"id": 2, "name": "undated", "status": "empty"},
        {"id": 3, "name": "newest", "status": "completed", "last_modification_date": 9000},
        {"id": 4, "name": "mid", "status": "completed", "last_modification_date": 5000},
    ]
    tio = FakeClient({"/scans": {"scans": scans}})
    findings = await tools.list_scans(tio, limit=4)
    names = [f.entity.name for f in findings if f.entity]
    assert names == ["newest", "mid", "old", "undated"]


@pytest.mark.asyncio
async def test_list_scans_disclose_truncation():
    scans = [{"id": i, "name": f"s{i}", "status": "completed",
              "last_modification_date": i} for i in range(141)]
    tio = FakeClient({"/scans": {"scans": scans}})
    findings = await tools.list_scans(tio, limit=25)
    assert "Showing 25 of 141" in findings[-1].title


@pytest.mark.asyncio
async def test_list_vulnerability_assets_reads_string_fqdn_and_ipv4():
    body = {"outputs": [{"states": [{"results": [{"assets": [
        {"id": "uuid-9", "fqdn": "db-09.corp.example", "ipv4": "192.0.2.10",
         "last_seen": "2026-11-28T08:15:00.000Z"}]}]}]}]}
    tio = FakeClient(responses={"/workbenches/vulnerabilities/1/outputs": body})
    findings = await tools.list_vulnerability_assets(tio, "1")
    host = findings[0]
    assert "db-09.corp.example affected by plugin 1" in host.title
    assert host.entity.name == "db-09.corp.example"
    assert {e.key: e.value for e in host.evidence}["ipv4"] == "192.0.2.10"
