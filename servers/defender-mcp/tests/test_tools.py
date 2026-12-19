import json

import httpx
import pytest
import respx
from f0_defender_mcp.tools import (
    _INCIDENT_DETAIL_EXPAND,
    get_incident,
    get_secure_score,
    hunt,
    isolate_host,
    list_alerts,
    list_incidents,
    release_host,
    run_hunting_query,
)
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.graph import GraphClient
from f0_sectools_core.gating.actions import ApprovalStore, AuditLog, GatedAction, TokenStore

CFG = PlatformConfig(tenant_id="t", client_id="c", client_secret="s")
TOKEN_URL = "https://login.microsoftonline.com/t/oauth2/v2.0/token"
GRAPH = "https://graph.microsoft.com/v1.0"
SEC = "https://api.security.microsoft.com/api"


def _token(router):
    router.post(TOKEN_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    )


def _sec_client():
    return GraphClient(
        CFG, base_url=SEC, scope="https://api.security.microsoft.com/.default"
    )


def _gate(tmp_path, enabled):
    return GatedAction(
        "defender.isolate_host",
        enabled=enabled,
        audit=AuditLog(str(tmp_path / "a.log")),
        token_store=TokenStore(str(tmp_path / "pending")),
        approvals=ApprovalStore(str(tmp_path / "gating")),
    )


@pytest.mark.asyncio
async def test_list_incidents_maps_to_findings():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents").mock(
            return_value=httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "id": "42",
                            "displayName": "Multi-stage incident",
                            "severity": "high",
                            "status": "active",
                            "alerts": [{}, {}, {}, {}],
                        }
                    ]
                },
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_incidents(gc)
    assert findings[0].finding_type.value == "incident"
    assert "Multi-stage incident" in findings[0].title
    # 4 alerts on a high incident escalates to critical
    assert findings[0].severity.value == "critical"


@pytest.mark.asyncio
async def test_list_incidents_403_returns_permission_finding():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents").mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await list_incidents(gc)
    assert findings[0].finding_type.value == "posture"
    assert "SecurityIncident.Read.All" in findings[0].title


@pytest.mark.asyncio
async def test_list_incidents_429_returns_rate_limited():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents").mock(
            return_value=httpx.Response(
                429, headers={"Retry-After": "0"}, json={"error": {"message": "Too many requests"}}
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_incidents(gc)
    assert findings[0].finding_type.value == "posture"
    assert "Rate limited" in findings[0].title


@pytest.mark.asyncio
async def test_get_secure_score_maps():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/secureScores").mock(
            return_value=httpx.Response(
                200,
                json={"value": [{"currentScore": 42.0, "maxScore": 100.0,
                                 "createdDateTime": "2026-06-28T00:00:00Z"}]},
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await get_secure_score(gc)
    assert findings[0].finding_type.value == "posture"
    assert "42" in findings[0].title
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["headline"] == "42%"
    assert findings[0].evidence[0].key == "headline"


@pytest.mark.asyncio
async def test_get_secure_score_does_not_paginate_history():
    # /security/secureScores is a daily-snapshot time series; we only need the
    # latest record. Regression: get_secure_score must NOT follow @odata.nextLink
    # through months of history — that pagination timed out against a live tenant.
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        page2 = router.get(
            GRAPH + "/security/secureScores", params={"$skiptoken": "next"}
        ).mock(
            return_value=httpx.Response(
                200, json={"value": [{"currentScore": 1.0, "maxScore": 100.0}]}
            )
        )
        router.get(GRAPH + "/security/secureScores", params={"$top": "1"}).mock(
            return_value=httpx.Response(
                200,
                json={
                    "value": [
                        {
                            "currentScore": 42.0,
                            "maxScore": 100.0,
                            "createdDateTime": "2026-06-28T00:00:00Z",
                        }
                    ],
                    "@odata.nextLink": GRAPH + "/security/secureScores?$skiptoken=next",
                },
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await get_secure_score(gc)
    assert "42" in findings[0].title  # uses the latest (head) score
    assert not page2.called  # did NOT paginate into history


@pytest.mark.asyncio
async def test_list_alerts_maps_with_mitre():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/alerts_v2").mock(
            return_value=httpx.Response(
                200,
                json={"value": [{"id": "a1", "title": "Suspicious PowerShell",
                                 "severity": "high", "status": "new",
                                 "mitreTechniques": ["T1059.001"]}]},
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_alerts(gc)
    assert findings[0].finding_type.value == "alert"
    assert any(r.id == "T1059.001" for r in findings[0].references)


@pytest.mark.asyncio
async def test_run_hunting_query_maps():
    with respx.mock as router:
        _token(router)
        router.post(GRAPH + "/security/runHuntingQuery").mock(
            return_value=httpx.Response(
                200,
                json={"schema": [{"name": "DeviceName"}],
                      "results": [{"DeviceName": "web-01"}, {"DeviceName": "web-02"}]},
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await run_hunting_query(gc, "DeviceProcessEvents | take 2")
    assert findings[0].finding_type.value == "hunt_result"
    assert "2" in findings[0].title


@pytest.mark.asyncio
async def test_isolate_host_no_token_returns_intent_no_call(tmp_path):
    with respx.mock as router:
        _token(router)
        post = router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=True)
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "suspected c2")
        assert findings[0].finding_type.value == "action"
        assert findings[0].recommended_action.gated_action == "defender.isolate_host"
        assert not post.called  # intent must not touch the API


@pytest.mark.asyncio
async def test_isolate_host_flag_off_refuses(tmp_path):
    with respx.mock as router:
        _token(router)
        post = router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=False)
        tok = gate.token_store.issue("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token=tok)
        assert findings[0].finding_type.value == "action"
        assert "disabled" in findings[0].title.lower()
        assert not post.called


@pytest.mark.asyncio
async def test_isolate_host_bad_token_refuses(tmp_path):
    with respx.mock as router:
        _token(router)
        post = router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=True)
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token="nope")
        assert findings[0].finding_type.value == "action"
        assert "token" in findings[0].title.lower()
        assert not post.called


@pytest.mark.asyncio
async def test_isolate_host_bad_device_id_charset_rejected_no_call(tmp_path):
    with respx.mock as router:
        _token(router)
        gate = _gate(tmp_path, enabled=True)
        bad_id = "dev\x1b[2K1"
        tok = gate.token_store.issue("defender.isolate_host", bad_id)
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, bad_id, "c2", confirmation_token=tok)
        assert len(findings) == 1
        assert "unsupported characters" in findings[0].title.lower()
        assert router.calls.call_count == 0  # no POST, not even the token exchange
        assert gate.approvals.list_pending() == []  # no pending request recorded


@pytest.mark.asyncio
async def test_isolate_host_valid_token_executes_and_audits(tmp_path):
    with respx.mock as router:
        _token(router)
        post = router.post(SEC + "/machines/dev-1/isolate").mock(
            return_value=httpx.Response(201, json={"id": "machineaction-9", "status": "Pending"})
        )
        gate = _gate(tmp_path, enabled=True)
        tok = gate.token_store.issue("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token=tok)
        assert post.called
        assert findings[0].finding_type.value == "action"
        assert "machineaction-9" in [e.value for e in findings[0].evidence]
        # audit line written
        assert (tmp_path / "a.log").read_text().strip() != ""


@pytest.mark.asyncio
async def test_isolate_host_403_degrades_to_permission_finding(tmp_path):
    with respx.mock as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate").mock(
            return_value=httpx.Response(403, json={"error": {"message": "forbidden"}})
        )
        gate = _gate(tmp_path, enabled=True)
        tok = gate.token_store.issue("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token=tok)
        assert "Machine.Isolate" in findings[0].title


@pytest.mark.asyncio
async def test_isolate_host_404_degrades(tmp_path):
    with respx.mock as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate").mock(
            return_value=httpx.Response(404, json={"error": {"message": "machine not found"}})
        )
        gate = _gate(tmp_path, enabled=True)
        tok = gate.token_store.issue("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token=tok)
        assert findings[0].finding_type.value == "action"
        assert "not applied" in findings[0].title


@pytest.mark.asyncio
async def test_isolate_host_503_degrades(tmp_path):
    with respx.mock as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate").mock(
            return_value=httpx.Response(503, json={"error": {"message": "upstream error"}})
        )
        gate = _gate(tmp_path, enabled=True)
        tok = gate.token_store.issue("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token=tok)
        assert "unavailable" in findings[0].title


@pytest.mark.asyncio
async def test_list_incidents_single_page_not_paginated():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        page2 = router.get(GRAPH + "/security/incidents", params={"$skiptoken": "x"}).mock(
            return_value=httpx.Response(200, json={"value": [{"id": "999", "severity": "high"}]})
        )
        router.get(GRAPH + "/security/incidents", params={"$top": "25"}).mock(
            return_value=httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "1", "displayName": "A", "severity": "high",
                         "status": "active", "alerts": []}
                    ],
                    "@odata.nextLink": GRAPH + "/security/incidents?$skiptoken=x",
                },
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_incidents(gc, limit=25)
    assert not page2.called  # did NOT paginate the whole tenant
    assert any("more results available" in f.title for f in findings)  # truncation note


@pytest.mark.asyncio
async def test_list_alerts_single_page_not_paginated():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        page2 = router.get(GRAPH + "/security/alerts_v2", params={"$skiptoken": "x"}).mock(
            return_value=httpx.Response(200, json={"value": [{"id": "999", "severity": "high"}]})
        )
        router.get(GRAPH + "/security/alerts_v2", params={"$top": "25"}).mock(
            return_value=httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "a1", "title": "T", "severity": "high",
                         "status": "new", "mitreTechniques": []}
                    ],
                    "@odata.nextLink": GRAPH + "/security/alerts_v2?$skiptoken=x",
                },
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_alerts(gc, limit=25)
    assert not page2.called
    assert any("more results available" in f.title for f in findings)


@pytest.mark.asyncio
async def test_release_host_valid_token_executes(tmp_path):
    with respx.mock as router:
        _token(router)
        post = router.post(SEC + "/machines/dev-1/unisolate").mock(
            return_value=httpx.Response(201, json={"id": "machineaction-10"})
        )
        gate = GatedAction(
            "defender.release_host",
            enabled=True,
            audit=AuditLog(str(tmp_path / "a.log")),
            token_store=TokenStore(str(tmp_path / "pending")),
        )
        tok = gate.token_store.issue("defender.release_host", "dev-1")
        async with _sec_client() as sec:
            findings = await release_host(sec, gate, "dev-1", "cleared", confirmation_token=tok)
        assert post.called
        assert "machineaction-10" in [e.value for e in findings[0].evidence]


@pytest.mark.asyncio
async def test_hunt_network_builds_correct_kql():
    with respx.mock as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery").mock(
            return_value=httpx.Response(200, json={"results": [{"DeviceName": "web-01"}]})
        )
        async with GraphClient(CFG) as gc:
            findings = await hunt(gc, "network", "evil.com", 24)
    body = json.loads(route.calls.last.request.content)
    assert "DeviceNetworkEvents" in body["Query"]
    assert 'RemoteUrl contains "evil.com"' in body["Query"]
    assert "ago(24h)" in body["Query"]
    assert findings[0].finding_type.value == "hunt_result"


@pytest.mark.asyncio
async def test_hunt_process_builds_correct_kql():
    with respx.mock as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        async with GraphClient(CFG) as gc:
            await hunt(gc, "process", "powershell.exe")
    body = json.loads(route.calls.last.request.content)
    assert "DeviceProcessEvents" in body["Query"]
    assert 'FileName has "powershell.exe"' in body["Query"]


@pytest.mark.asyncio
async def test_hunt_logon_without_indicator_omits_account_filter():
    with respx.mock as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        async with GraphClient(CFG) as gc:
            await hunt(gc, "logon")
    body = json.loads(route.calls.last.request.content)
    assert "DeviceLogonEvents" in body["Query"]
    assert "AccountName has" not in body["Query"]


@pytest.mark.asyncio
async def test_hunt_email_with_indicator_adds_filter():
    with respx.mock as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        async with GraphClient(CFG) as gc:
            await hunt(gc, "email", "bad@sender.com")
    body = json.loads(route.calls.last.request.content)
    assert "EmailEvents" in body["Query"]
    assert 'SenderFromAddress has "bad@sender.com"' in body["Query"]


@pytest.mark.asyncio
async def test_hunt_network_requires_indicator_no_call():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery")
        async with GraphClient(CFG) as gc:
            findings = await hunt(gc, "network", "")
    assert not route.called
    assert "needs an indicator" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_hunt_invalid_indicator_rejected_no_call():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery")
        async with GraphClient(CFG) as gc:
            findings = await hunt(gc, "network", 'evil".io')
    assert not route.called
    assert "unsupported characters" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_hunt_unknown_category_no_call():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery")
        async with GraphClient(CFG) as gc:
            findings = await hunt(gc, "dns", "evil.com")
    assert not route.called
    assert "unknown hunt category" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_hunt_backslash_indicator_rejected_no_call():
    # Backslash is the KQL escape char inside "..."; reject rather than build a
    # malformed query.
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery")
        async with GraphClient(CFG) as gc:
            findings = await hunt(gc, "process", r"C:\Temp\evil.exe")
    assert not route.called
    assert "unsupported characters" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_hunt_query_400_is_graceful_not_raised():
    # A bad query (e.g. wrong field name) must degrade to a finding, never raise.
    with respx.mock as router:
        _token(router)
        router.post(GRAPH + "/security/runHuntingQuery").mock(
            return_value=httpx.Response(400, json={"error": {"message": "Fix semantic errors"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await hunt(gc, "network", "evil.com")
    assert findings[0].finding_type.value == "posture"
    assert "failed" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_hunt_clamps_time_window():
    with respx.mock as router:
        _token(router)
        route = router.post(GRAPH + "/security/runHuntingQuery").mock(
            return_value=httpx.Response(200, json={"results": []})
        )
        async with GraphClient(CFG) as gc:
            await hunt(gc, "network", "evil.com", 99999)
    body = json.loads(route.calls.last.request.content)
    assert "ago(720h)" in body["Query"]


@pytest.mark.asyncio
async def test_isolate_host_intent_records_pending_request(tmp_path):
    with respx.mock as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=True)
        async with _sec_client() as sec:
            await isolate_host(sec, gate, "dev-1", "suspected c2")
    pending = gate.approvals.list_pending()
    assert len(pending) == 1
    assert pending[0]["action"] == "defender.isolate_host"
    assert pending[0]["target"] == "dev-1"


@pytest.mark.asyncio
async def test_isolate_host_same_call_after_approval_executes(tmp_path):
    with respx.mock as router:
        _token(router)
        post = router.post(SEC + "/machines/dev-1/isolate").mock(
            return_value=httpx.Response(201, json={"id": "act-1", "status": "Pending"})
        )
        gate = _gate(tmp_path, enabled=True)
        gate.approvals.approve("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "suspected c2")
    assert post.call_count == 1
    assert "Action completed" in findings[0].title
    import json as _json
    entry = _json.loads((tmp_path / "a.log").read_text().strip())
    assert entry["method"] == "approval"


@pytest.mark.asyncio
async def test_isolate_host_approval_for_other_device_still_intent(tmp_path):
    with respx.mock as router:
        _token(router)
        post = router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=True)
        gate.approvals.approve("defender.isolate_host", "dev-9")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2")
    assert not post.called
    assert "Pending action" in findings[0].title


@pytest.mark.asyncio
async def test_severity_and_category_enums_closed():
    from f0_defender_mcp import server
    tools = {t.name: t for t in await server.mcp.list_tools()}
    for name in ("list_incidents", "list_alerts"):
        enum = tools[name].input_schema["properties"]["severity_min"]["enum"]
        assert set(enum) == {"info", "low", "medium", "high", "critical"}
    assert set(tools["hunt"].input_schema["properties"]["category"]["enum"]) == {
        "network", "process", "logon", "email"}


def _captured_params(router, path: str) -> dict[str, str]:
    """Query params the tool actually sent to Graph, for the last call to `path`.

    Must be called INSIDE the respx.mock block — the context manager clears
    router.calls on exit.
    """
    for call in reversed(router.calls):
        if path in str(call.request.url):
            return dict(call.request.url.params)
    raise AssertionError(f"no request captured for {path}")


async def _call(router, path, tool, body=None, **kwargs):
    """Run `tool` against a mocked `path` and return (findings, params sent)."""
    _token(router)
    router.get(GRAPH + path).mock(
        return_value=httpx.Response(200, json=body if body is not None else {"value": []})
    )
    async with GraphClient(CFG) as gc:
        findings = await tool(gc, **kwargs)
    return findings, _captured_params(router, path)


@pytest.mark.asyncio
async def test_list_incidents_filters_and_orders_server_side():
    # Filtering an already-bounded page cannot reach rows the bound excluded:
    # a tenant whose first page is resolved noise reported "no open incidents".
    with respx.mock as router:
        _, params = await _call(router, "/security/incidents", list_incidents)
    assert params["$filter"] == (
        "status ne 'resolved' and status ne 'redirected' "
        "and (severity eq 'medium' or severity eq 'high')"
    )
    assert params["$orderby"] == "createdDateTime desc"
    assert params["$count"] == "true"
    assert params["$expand"] == "alerts($select=id,severity,status,mitreTechniques)"
    assert "displayName" in params["$select"]


@pytest.mark.asyncio
async def test_list_alerts_uses_the_alert_status_vocabulary():
    # alerts_v2 rejects `status eq 'active'` with HTTP 400 (verified live), and
    # `awaitingAction` is valid on incidents but not on alerts — the two
    # endpoints must not share one status constant.
    with respx.mock as router:
        _, params = await _call(router, "/security/alerts_v2", list_alerts)
    assert params["$filter"] == "status ne 'resolved' and (severity eq 'high')"
    assert "active" not in params["$filter"]
    assert "redirected" not in params["$filter"]
    assert params["$orderby"] == "createdDateTime desc"


@pytest.mark.asyncio
@pytest.mark.parametrize("severity_min", ["info", "low", "high"])
async def test_list_alerts_sends_no_select(severity_min):
    # Verified live 2026-12-06: `$select=mitreTechniques` on /security/alerts_v2
    # is HTTP 500, alone or beside any other field, so every list_alerts call
    # failed whatever its arguments. The other six fields select fine, but the
    # findings need the techniques, so the whole entity is fetched instead.
    with respx.mock as router:
        _, params = await _call(
            router, "/security/alerts_v2", list_alerts, severity_min=severity_min)
    assert "$select" not in params
    assert params["$top"] == "25"  # still one bounded page


@pytest.mark.asyncio
async def test_list_incidents_still_selects():
    # The 500 is specific to a top-level $select on alerts_v2: the same field
    # inside an incident's $expand works (verified live), so incidents keep the
    # small payload.
    with respx.mock as router:
        _, params = await _call(router, "/security/incidents", list_incidents)
    assert params["$select"] == "id,displayName,severity,status,createdDateTime"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path,tool",
    [("/security/incidents", list_incidents), ("/security/alerts_v2", list_alerts)],
)
async def test_state_all_reaches_history(path, tool):
    with respx.mock as router:
        _, params = await _call(router, path, tool, state="all")
    assert "status ne" not in params["$filter"]
    assert params["$orderby"] == "createdDateTime desc"  # history stays newest-first


@pytest.mark.asyncio
async def test_severity_min_info_emits_no_severity_clause():
    # Regression: `info` was absent from the severity lookup and silently became
    # `medium`, dropping exactly the low/info rows the caller asked for.
    with respx.mock as router:
        _, params = await _call(router, "/security/alerts_v2", list_alerts, severity_min="info")
    assert params["$filter"] == "status ne 'resolved'"
    assert "severity" not in params["$filter"]


@pytest.mark.asyncio
async def test_severity_min_critical_asks_graph_for_high_then_refines():
    # Graph has no `critical`; ours is derived from a high incident correlating
    # many alerts. Previously `critical` was absent from the lookup and silently
    # became `medium`, returning medium and high items the caller excluded.
    body = {
        "value": [
            {"id": "1", "displayName": "Correlated", "severity": "high",
             "status": "active", "alerts": [{}, {}, {}, {}]},
            {"id": "2", "displayName": "Lone high", "severity": "high",
             "status": "active", "alerts": [{}]},
        ]
    }
    with respx.mock as router:
        findings, params = await _call(
            router, "/security/incidents", list_incidents, body, severity_min="critical"
        )
    assert params["$filter"].endswith("(severity eq 'high')")
    titles = [f.title for f in findings]
    assert titles == ["Correlated"]  # the un-escalated high incident is excluded
    assert findings[0].severity.value == "critical"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path,tool",
    [("/security/incidents", list_incidents), ("/security/alerts_v2", list_alerts)],
)
async def test_unsupported_severity_min_is_reported_not_reinterpreted(path, tool):
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        route = router.get(GRAPH + path).mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            findings = await tool(gc, severity_min="urgent")
    assert not route.called  # no query is sent on an unusable filter
    assert "Unsupported severity_min" in findings[0].title
    assert "critical" in findings[0].recommended_action.summary


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path,tool",
    [("/security/incidents", list_incidents), ("/security/alerts_v2", list_alerts)],
)
async def test_unsupported_state_is_reported_not_reinterpreted(path, tool):
    # `state` is validated too: "active" is a plausible guess (Entra's tools use
    # that word) and silently treating it as "open" would be the same
    # contract-vs-behaviour gap this module was fixed for.
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        route = router.get(GRAPH + path).mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            findings = await tool(gc, state="active")
    assert not route.called
    assert "Unsupported state 'active'" in findings[0].title
    assert findings[0].recommended_action.summary == "Use one of: open, all."


@pytest.mark.asyncio
async def test_no_truncation_note_when_the_page_was_complete():
    # severity_min="critical" filters `high` down to the escalated ones HERE, so
    # shown < fetched is normal. Truncation is judged on what the SERVER
    # returned, not on what survived the refinement.
    body = {
        "value": [
            {"id": "1", "displayName": "Correlated", "severity": "high",
             "status": "active", "alerts": [{}, {}, {}, {}]},
            {"id": "2", "displayName": "Lone high", "severity": "high",
             "status": "active", "alerts": [{}]},
        ],
        "@odata.count": 2,
    }
    with respx.mock as router:
        findings, _ = await _call(
            router, "/security/incidents", list_incidents, body, severity_min="critical"
        )
    assert len(findings) == 1  # the escalated one, and NO "more available" note
    assert "Showing" not in findings[0].title


@pytest.mark.asyncio
async def test_incident_alert_count_requires_the_expand():
    # /security/incidents omits `alerts` entirely without $expand, so the count
    # was always 0 and the ">3 alerts -> critical" rule could never fire. The
    # old fixture hand-fed an `alerts` array the real API never sends.
    unexpanded = {"value": [{"id": "1", "displayName": "No expand", "severity": "high",
                             "status": "active"}]}
    with respx.mock as router:
        findings, params = await _call(
            router, "/security/incidents", list_incidents, unexpanded
        )
    assert params["$expand"].startswith("alerts(")  # the expand IS requested
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["alerts"] == "0"
    assert findings[0].severity.value == "high"  # no alerts -> no escalation


@pytest.mark.asyncio
async def test_truncation_note_reports_the_filtered_total():
    # $count reflects the $filter, so it counts what the caller asked for rather
    # than the whole collection (3,151 alerts on the validation tenant, 6 open).
    body = {
        "value": [{"id": "a1", "title": "T", "severity": "high", "status": "new"}],
        "@odata.count": 6,
    }
    with respx.mock as router:
        findings, _ = await _call(router, "/security/alerts_v2", list_alerts, body, limit=1)
    assert "Showing 1 of 6" in findings[-1].title


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "path,tool,closed_status",
    [
        ("/security/incidents", list_incidents, "resolved"),
        ("/security/incidents", list_incidents, "redirected"),
        ("/security/alerts_v2", list_alerts, "resolved"),
    ],
)
async def test_closed_records_are_dropped_if_the_server_ignores_the_filter(
    path, tool, closed_status
):
    # Graph demonstrably accepts a param and silently ignores it ($orderby on
    # lastUpdateDateTime does exactly that). If the status $filter were dropped
    # the same way, an already-handled record must NOT reappear as open.
    body = {
        "value": [
            {"id": "1", "displayName": "Handled", "title": "Handled",
             "severity": "high", "status": closed_status},
            {"id": "2", "displayName": "Open", "title": "Open",
             "severity": "high", "status": "new"},
        ]
    }
    with respx.mock as router:
        findings, _ = await _call(router, path, tool, body, severity_min="high")
    assert [f.title for f in findings] == ["Open"]


@pytest.mark.asyncio
async def test_state_all_keeps_closed_records():
    # The backstop must not fight state="all", whose whole purpose is history.
    body = {
        "value": [
            {"id": "1", "title": "Handled", "severity": "high", "status": "resolved"},
            {"id": "2", "title": "Open", "severity": "high", "status": "new"},
        ]
    }
    with respx.mock as router:
        findings, _ = await _call(
            router, "/security/alerts_v2", list_alerts, body, severity_min="high", state="all"
        )
    assert [f.title for f in findings] == ["Handled", "Open"]


@pytest.mark.asyncio
async def test_enum_arguments_are_case_insensitive():
    # Small local models vary their casing. Folding case is not the same as
    # silently reinterpreting an unknown value — that still fails loudly.
    with respx.mock as router:
        _, params = await _call(
            router, "/security/alerts_v2", list_alerts, severity_min="High", state="OPEN"
        )
    assert params["$filter"] == "status ne 'resolved' and (severity eq 'high')"


@pytest.mark.asyncio
async def test_bad_argument_finding_echoes_what_the_caller_sent():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        router.get(GRAPH + "/security/alerts_v2").mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            findings = await list_alerts(gc, severity_min="Urgent")
    assert "Unsupported severity_min 'Urgent'" in findings[0].title


INC = {"id": "4410", "displayName": "Multi-stage incident", "severity": "high", "status": "active",
       "createdDateTime": "2026-11-30T08:00:00Z", "alerts": [
    {"id": "da-1003", "title": "Suspicious LDAP query", "severity": "medium", "status": "new",
     "category": "Discovery", "mitreTechniques": ["T1087"],
     "createdDateTime": "2026-11-30T08:05:00Z",
     "evidence": [
        {"@odata.type": "#microsoft.graph.security.deviceEvidence",
         "deviceDnsName": "FIN-WS-014.corp.example"},
        {"@odata.type": "#microsoft.graph.security.userEvidence",
         "userAccount": {"accountName": "j.ortega", "userPrincipalName": "j.ortega@corp.example"}},
        {"@odata.type": "#microsoft.graph.security.processEvidence", "processCommandLine": "x"}]},
    {"id": "da-1007", "title": "Credential access", "severity": "high", "status": "new",
     "category": "CredentialAccess", "mitreTechniques": [],
     "createdDateTime": "2026-11-30T09:00:00Z",
     "evidence": [{"@odata.type": "#microsoft.graph.security.deviceEvidence",
                   "deviceDnsName": "fin-ws-014.corp.example"}]}]}


def _ev(f):
    return {e.key: e.value for e in f.evidence}


@pytest.mark.asyncio
async def test_get_incident_returns_incident_then_its_alerts():
    with respx.mock as router:
        _token(router)
        route = router.get(GRAPH + "/security/incidents/4410").mock(
            return_value=httpx.Response(200, json=INC)
        )
        async with GraphClient(CFG) as gc:
            f = await get_incident(gc, "4410")
    assert len(f) == 3
    assert f[0].finding_type.value == "incident"
    assert f[0].entity.id == "4410"
    ev = _ev(f[0])
    assert ev["alerts"] == "2"
    assert ev["hosts"] == "FIN-WS-014.corp.example"
    assert ev["accounts"] == "j.ortega@corp.example"
    assert f[1].entity.id == "da-1007"  # newest first
    assert f[2].entity.id == "da-1003"
    assert [r.id for r in f[2].references] == ["T1087"]
    assert all(_ev(a)["incident_id"] == "4410" for a in f[1:])
    assert "accounts" not in _ev(f[1])
    assert _ev(f[2])["accounts"] == "j.ortega@corp.example"
    assert route.calls.last.request.url.params["$expand"] == _INCIDENT_DETAIL_EXPAND


def _inc_with(alerts):
    return {**INC, "alerts": alerts}


@pytest.mark.asyncio
async def test_get_incident_caps_alerts_and_says_more():
    alerts = [
        {"id": f"da-{i}", "title": "a", "severity": "low", "status": "new",
         "createdDateTime": f"2026-11-30T09:{i:02d}:00Z", "evidence": []}
        for i in range(30)
    ]
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents/4410").mock(
            return_value=httpx.Response(200, json=_inc_with(alerts))
        )
        async with GraphClient(CFG) as gc:
            f = await get_incident(gc, "4410")
    assert len(f) == 1 + 25 + 1
    assert f[0].evidence[0].value == "30"
    assert "Showing 25 of 30" in f[-1].title
    assert f[1].entity.id == "da-29"


@pytest.mark.asyncio
async def test_get_incident_caps_entities_per_finding():
    alert = {"id": "da-1", "title": "a", "severity": "low", "status": "new",
             "createdDateTime": "2026-11-30T09:00:00Z",
             "evidence": [{"@odata.type": "#microsoft.graph.security.deviceEvidence",
                           "deviceDnsName": f"host{i}.example"} for i in range(8)]}
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents/4410").mock(
            return_value=httpx.Response(200, json=_inc_with([alert]))
        )
        async with GraphClient(CFG) as gc:
            f = await get_incident(gc, "4410")
    expected = "host0.example, host1.example, host2.example, host3.example, host4.example, +3 more"
    assert _ev(f[0])["hosts"] == expected
    assert _ev(f[1])["hosts"] == expected


@pytest.mark.asyncio
async def test_get_incident_rejects_bad_id_without_a_request():
    with respx.mock as router:
        _token(router)
        get_route = router.get(url__regex=r".*/security/incidents.*")
        async with GraphClient(CFG) as gc:
            f = await get_incident(gc, "4410/../x")
        assert len(f) == 1
        assert f[0].finding_type.value == "posture"
        assert "list_incidents" in f[0].recommended_action.summary
        assert not get_route.called


@pytest.mark.asyncio
async def test_get_incident_unknown_id_is_a_finding():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents/9999").mock(
            return_value=httpx.Response(404, json={"error": {"message": "not found"}})
        )
        async with GraphClient(CFG) as gc:
            f = await get_incident(gc, "9999")
    assert len(f) == 1
    assert f[0].finding_type.value == "posture"
    assert f[0].severity.value == "info"
    assert f[0].title == "No Defender incident with id 9999"


@pytest.mark.asyncio
async def test_get_incident_missing_permission_is_a_finding():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents").mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        router.get(GRAPH + "/security/incidents/4410").mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            f = await get_incident(gc, "4410")
            expected = await list_incidents(gc)
    assert len(f) == 1
    assert f[0].title == expected[0].title
    assert "SecurityIncident.Read.All" in f[0].model_dump_json()


@pytest.mark.asyncio
async def test_get_incident_output_survives_render():
    from f0_defender_mcp.server import _render

    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/security/incidents/4410").mock(
            return_value=httpx.Response(200, json=INC)
        )
        async with GraphClient(CFG) as gc:
            f = await get_incident(gc, "4410")
    out = _render(f)
    assert len(out) == len(f)
    assert {e["key"]: e["value"] for e in out[0]["evidence"]}["accounts"] == (
        "j.ortega@corp.example"
    )


# ── cloud model boundary: gated tools refuse on the first call ──────────────

def _release_gate(tmp_path, enabled=True):
    return GatedAction(
        "defender.release_host",
        enabled=enabled,
        audit=AuditLog(str(tmp_path / "a.log")),
        token_store=TokenStore(str(tmp_path / "pending")),
        approvals=ApprovalStore(str(tmp_path / "gating")),
    )


@pytest.mark.asyncio
async def test_isolate_host_cloud_refuses_on_first_call_no_call_no_request(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=True)
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "suspected c2")
        assert len(router.calls) == 0  # no platform call of any kind
    assert len(findings) == 1
    assert findings[0].source == "defender"
    assert "refused while tool results go to a hosted model" in findings[0].title
    assert gate.approvals.list_pending() == []  # no watcher request


@pytest.mark.asyncio
async def test_isolate_host_cloud_refuses_with_a_valid_token(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=True)
        tok = gate.token_store.issue("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token=tok)
        assert len(router.calls) == 0
    assert len(findings) == 1
    assert "refused while tool results go to a hosted model" in findings[0].title
    assert gate.token_store.consume("defender.isolate_host", "dev-1", tok) is True  # not consumed
    assert gate.approvals.list_pending() == []


@pytest.mark.asyncio
async def test_release_host_cloud_refuses(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/unisolate")
        gate = _release_gate(tmp_path)
        async with _sec_client() as sec:
            findings = await release_host(sec, gate, "dev-1", "cleared")
        assert len(router.calls) == 0
    assert len(findings) == 1
    assert "refused while tool results go to a hosted model" in findings[0].title
    assert gate.approvals.list_pending() == []


@pytest.mark.asyncio
async def test_isolate_host_cloud_with_flag_off_gives_the_cloud_refusal(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=False)
        tok = gate.token_store.issue("defender.isolate_host", "dev-1")
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "c2", confirmation_token=tok)
        assert len(router.calls) == 0
    assert len(findings) == 1
    assert "refused while tool results go to a hosted model" in findings[0].title
    assert "ALLOW_WRITE" not in findings[0].recommended_action.summary
