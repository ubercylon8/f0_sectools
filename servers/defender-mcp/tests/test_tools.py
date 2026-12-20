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


def _no_summary(findings):
    """The findings without list_incidents' leading summary (rows and notes stay)."""
    return [f for f in findings if not (
        f.evidence and f.evidence[0].key == "part" and f.evidence[0].value == "summary")]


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
            findings = _no_summary(await list_incidents(gc))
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
        router.get(GRAPH + "/security/incidents", params={"$top": "1"}).mock(
            return_value=httpx.Response(200, json={"value": [], "@odata.count": 1})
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
    """Query params the tool actually sent to Graph, for the last page request to `path`.

    list_incidents also sends count requests for its summary ($select=id); those are skipped.
    Must be called INSIDE the respx.mock block — the context manager clears
    router.calls on exit.
    """
    for call in reversed(router.calls):
        if path in str(call.request.url) and call.request.url.params.get("$select") != "id":
            return dict(call.request.url.params)
    raise AssertionError(f"no request captured for {path}")


async def _call(router, path, tool, body=None, **kwargs):
    """Run `tool` against a mocked `path` and return (findings, params sent)."""
    _token(router)
    router.get(GRAPH + path).mock(
        return_value=httpx.Response(200, json=body if body is not None else {"value": []})
    )
    async with GraphClient(CFG) as gc:
        findings = _no_summary(await tool(gc, **kwargs))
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


# ── Phase 3 wave 3: incident counts by severity, exact keys on an incident ──────

from f0_sectools_core.auth.graph import GraphError  # noqa: E402
from f0_sectools_core.paging import is_row  # noqa: E402

_SEV_OF = {"high": 14, "medium": 21, "low": 9, "informational": 3}


class _CountingGraph:
    """Answers the page request with `rows`, and a count request ($top=1) with the
    number for its severity clause; `fail` maps a severity (or "total") to an error."""

    def __init__(self, rows=None, fail=None, no_count=()):
        self.rows = rows if rows is not None else [
            {"id": str(i), "displayName": "x", "severity": "medium", "status": "active",
             "createdDateTime": f"2026-12-0{1 + i % 9}T00:00:00Z", "alerts": []}
            for i in range(30)]
        self.fail = fail or {}
        self.no_count = set(no_count)
        self.calls = []

    async def get(self, path, params=None):
        params = dict(params or {})
        self.calls.append((path, params))
        if params.get("$top") != 1:
            page = {"value": self.rows[: params["$top"]], "@odata.count": len(self.rows)}
            if len(self.rows) > params["$top"]:
                page["@odata.nextLink"] = "next"
            return page
        flt = params.get("$filter", "")
        sev = next((s for s in _SEV_OF if f"severity eq '{s}'" in flt), "total")
        if sev in self.fail:
            raise self.fail[sev]
        if sev in self.no_count:
            return {"value": []}
        n = sum(_SEV_OF.values()) if sev == "total" else _SEV_OF[sev]
        return {"value": [{"id": "1"}], "@odata.count": n}


def _count_calls(gc):
    return [p for _, p in gc.calls if p.get("$top") == 1]


@pytest.mark.asyncio
async def test_list_incidents_leads_with_counts_by_severity_from_the_server():
    f = await list_incidents(_CountingGraph())
    assert not is_row(f[0])
    ev = _ev(f[0])
    assert (ev["incidents_total"], ev["incidents_high"], ev["incidents_medium"],
            ev["incidents_low"], ev["incidents_informational"],
            ev["incidents_other_severity"]) == ("47", "14", "21", "9", "3", "0")
    assert ev["incidents_scope"] == "open"
    assert f[0].title == "Open Defender incidents: 47 (high 14, medium 21, low 9, informational 3)"
    assert "critical" in ev["severity_note"] and "high" in ev["severity_note"]


@pytest.mark.asyncio
async def test_list_incidents_counts_ignore_severity_min_and_limit():
    gc = _CountingGraph()
    f = await list_incidents(gc, severity_min="high", limit=5)
    ev = _ev(f[0])
    assert (ev["incidents_total"], ev["incidents_medium"]) == ("47", "21")
    assert ev["rows_severity_floor"] == "high"
    assert len([x for x in f if is_row(x)]) <= 5        # the summary is not one of the 5


@pytest.mark.asyncio
async def test_list_incidents_count_requests_carry_the_state_and_one_severity():
    gc = _CountingGraph()
    await list_incidents(gc)
    counts = _count_calls(gc)
    assert len(counts) == 5
    for p in counts:
        assert p["$count"] == "true" and p["$select"] == "id"
        assert "status ne 'resolved'" in p["$filter"] and "status ne 'redirected'" in p["$filter"]
        assert "$expand" not in p and "$orderby" not in p
    severities = sorted(s for p in counts for s in _SEV_OF if f"severity eq '{s}'" in p["$filter"])
    assert severities == sorted(_SEV_OF)


@pytest.mark.asyncio
async def test_list_incidents_state_all_counts_everything_and_says_so():
    gc = _CountingGraph()
    f = await list_incidents(gc, state="all")
    assert all("status" not in p.get("$filter", "") for p in _count_calls(gc))
    assert _ev(f[0])["incidents_scope"] == "open and closed"
    assert f[0].title.startswith("Defender incidents, open and closed: 47")


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [GraphError(503, "unavailable"),
                                   httpx.ReadTimeout("slow")])
async def test_list_incidents_a_failed_count_reads_not_read_and_rows_still_return(error):
    f = await list_incidents(_CountingGraph(fail={"medium": error}))
    ev = _ev(f[0])
    assert ev["incidents_medium"].startswith("not read")
    assert ev["incidents_other_severity"].startswith("not read")
    assert ev["incidents_total"] == "47" and ev["incidents_high"] == "14"
    assert "medium not read" in f[0].title
    assert len([x for x in f if is_row(x)]) == 25


@pytest.mark.asyncio
async def test_list_incidents_a_count_graph_does_not_give_is_not_read_never_zero():
    f = await list_incidents(_CountingGraph(no_count={"total"}))
    ev = _ev(f[0])
    assert ev["incidents_total"].startswith("not read")
    assert ev["incidents_other_severity"].startswith("not read")
    assert "0" not in ev["incidents_total"]


@pytest.mark.asyncio
async def test_list_incidents_bad_argument_makes_no_count_request():
    gc = _CountingGraph()
    f = await list_incidents(gc, severity_min="urgent")
    assert len(f) == 1 and gc.calls == []


@pytest.mark.asyncio
async def test_list_incidents_permission_error_on_the_page_gives_only_that_finding():
    gc = _CountingGraph(rows=[])

    async def denied(path, params=None):
        raise GraphError(403, "Forbidden")

    gc.get = denied
    f = await list_incidents(gc)
    assert len(f) == 1 and "SecurityIncident.Read.All" in f[0].model_dump_json()


def _host(dns=None, name=None, mde=None):
    e = {"@odata.type": "#microsoft.graph.security.deviceEvidence"}
    for k, v in (("deviceDnsName", dns), ("hostName", name), ("mdeDeviceId", mde)):
        if v is not None:
            e[k] = v
    return e


def _user(upn=None, account=None, oid=None):
    acct = {k: v for k, v in (("userPrincipalName", upn), ("accountName", account),
                              ("azureAdUserId", oid)) if v is not None}
    return {"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": acct}


def _alert(i, techniques=(), evidence=()):
    return {"id": f"da-{i:02d}", "title": "a", "severity": "high", "status": "new",
            "createdDateTime": f"2026-11-30T{i // 60:02d}:{i % 60:02d}:00Z",
            "mitreTechniques": list(techniques), "evidence": list(evidence)}


class _OneIncident:
    def __init__(self, alerts):
        self.inc = _inc_with(alerts)

    async def get(self, path, params=None):
        return self.inc


WS_ID = "4f2a9c1b8e7d6a5f4e3d2c1b0a9f8e7d6c5b4a39"
LAB_ID = "0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c"
ANA_OID = "7c3e1a2b-4d5e-4f60-8a9b-0c1d2e3f4a5b"
SVC_OID = "1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d"


@pytest.mark.asyncio
async def test_get_incident_techniques_come_from_every_alert_in_first_seen_order():
    alerts = [_alert(0, ["T1566.001"]), _alert(1, ["T1204.002"])] + [
        _alert(i, ["T1059.001", "T1003.001"]) for i in range(2, 30)]
    f = await get_incident(_OneIncident(alerts), "4410")
    assert _ev(f[0])["techniques"] == "T1566.001, T1204.002, T1059.001, T1003.001"
    assert [r.id for r in f[0].references] == ["T1566.001", "T1204.002", "T1059.001", "T1003.001"]
    shown = {r.id for a in f[1:] for r in a.references}
    assert "T1566.001" not in shown                       # its alert is beyond the 25 shown


@pytest.mark.asyncio
async def test_get_incident_techniques_are_capped_and_bad_values_dropped():
    alerts = [_alert(i, [f"T{1000 + i}"]) for i in range(20)] + [
        _alert(20, ["not a technique", "T1059.001; drop", ""])]
    f = await get_incident(_OneIncident(alerts), "4410")
    value = _ev(f[0])["techniques"]
    assert value.startswith("T1000, T1001,") and value.endswith(", +5 more")
    assert "not a technique" not in value and "drop" not in value
    assert len(f[0].references) == 15


@pytest.mark.asyncio
async def test_get_incident_gives_each_host_its_device_id_and_keeps_a_host_with_no_dns_name():
    alerts = [_alert(1, evidence=[_host("ws-01.corp.example", "ws-01", WS_ID)]),
              _alert(2, evidence=[_host(name="lab-07", mde=LAB_ID)]),
              _alert(3, evidence=[_host("ws-01.corp.example", "ws-01", WS_ID)])]
    ev = _ev((await get_incident(_OneIncident(alerts), "4410"))[0])
    assert ev["hosts"] == "ws-01.corp.example, lab-07"
    assert ev["host_ids"] == f"ws-01.corp.example: {WS_ID}, lab-07: {LAB_ID}"


@pytest.mark.asyncio
async def test_get_incident_a_host_without_a_usable_id_says_so():
    alerts = [_alert(1, evidence=[_host("ws-02.corp.example"),
                                  _host("ws-03.corp.example", mde="bad id/../x")])]
    ev = _ev((await get_incident(_OneIncident(alerts), "4410"))[0])
    assert ev["host_ids"] == "ws-02.corp.example: no device id, ws-03.corp.example: no device id"


@pytest.mark.asyncio
async def test_get_incident_marks_an_account_with_no_sign_in_name_and_gives_object_ids():
    alerts = [_alert(1, evidence=[_user("ana.diaz@corp.example", "ana.diaz", ANA_OID),
                                  _user(account="svc-backup", oid=SVC_OID),
                                  _user(account="local-admin")])]
    ev = _ev((await get_incident(_OneIncident(alerts), "4410"))[0])
    assert ev["accounts"] == ("ana.diaz@corp.example, svc-backup (not a sign-in name), "
                              "local-admin (not a sign-in name)")
    assert ev["account_ids"] == (f"ana.diaz@corp.example: {ANA_OID}, svc-backup: {SVC_OID}, "
                                 "local-admin: no object id")


@pytest.mark.asyncio
async def test_get_incident_a_name_cannot_break_the_name_id_pairs():
    alerts = [_alert(1, evidence=[_host("evil.example, x: y", mde=WS_ID),
                                  _user(account="bad, name: z", oid=SVC_OID)])]
    ev = _ev((await get_incident(_OneIncident(alerts), "4410"))[0])
    assert ev["host_ids"] == f"evil.example x y: {WS_ID}"
    assert ev["account_ids"] == f"bad name z: {SVC_OID}"


@pytest.mark.asyncio
async def test_get_incident_alert_rows_carry_names_not_ids():
    alerts = [_alert(1, evidence=[_host(name="lab-07", mde=LAB_ID),
                                  _user(account="svc-backup", oid=SVC_OID)])]
    f = await get_incident(_OneIncident(alerts), "4410")
    ev = _ev(f[1])
    assert ev["hosts"] == "lab-07"
    assert ev["accounts"] == "svc-backup (not a sign-in name)"
    assert "host_ids" not in ev and "account_ids" not in ev


# ── review fixes ────────────────────────────────────────────────────────────────

class _IgnoresSeverity(_CountingGraph):
    """Graph accepting `severity eq` on a count request and ignoring it."""

    async def get(self, path, params=None):
        params = dict(params or {})
        if params.get("$top") == 1:
            self.calls.append((path, params))
            return {"value": [], "@odata.count": 47}
        return await super().get(path, params)


@pytest.mark.asyncio
async def test_list_incidents_severity_counts_that_exceed_the_total_are_not_read():
    f = await list_incidents(_IgnoresSeverity())
    ev = _ev(f[0])
    assert ev["incidents_total"] == "47"
    for sev in ("high", "medium", "low", "informational", "other_severity"):
        assert ev[f"incidents_{sev}"].startswith("not read"), sev
    assert "do not add up" in ev["incidents_high"]
    assert f[0].title == ("Open Defender incidents: 47 (high not read, medium not read, "
                          "low not read, informational not read)")


class _BadCountBody(_CountingGraph):
    async def get(self, path, params=None):
        if dict(params or {}).get("$top") == 1:
            raise ValueError("Expecting value: line 1 column 1 (char 0)")
        return await super().get(path, params)


@pytest.mark.asyncio
async def test_list_incidents_an_unreadable_count_response_keeps_the_rows():
    f = await list_incidents(_BadCountBody())
    assert _ev(f[0])["incidents_total"] == "not read (bad response)"
    assert len([x for x in f if is_row(x)]) == 25


class _SlowCounts(_CountingGraph):
    async def get(self, path, params=None):
        if dict(params or {}).get("$top") == 1:
            import asyncio
            await asyncio.sleep(5)
        return await super().get(path, params)


@pytest.mark.asyncio
async def test_list_incidents_slow_counts_do_not_hold_the_rows(monkeypatch):
    from f0_defender_mcp import tools as dtools
    monkeypatch.setattr(dtools, "_COUNT_DEADLINE_S", 0.05)
    f = await list_incidents(_SlowCounts())
    assert _ev(f[0])["incidents_total"] == "not read (timeout)"
    assert _ev(f[0])["incidents_high"] == "not read (timeout)"
    assert len([x for x in f if is_row(x)]) == 25


@pytest.mark.asyncio
async def test_get_incident_one_host_named_twice_keeps_one_pair_with_its_id():
    alerts = [_alert(1, evidence=[_host("ws-01.corp.example")]),
              _alert(2, evidence=[_host("WS-01.corp.example", mde=WS_ID)]),
              _alert(3, evidence=[_user(account="svc-backup"),
                                  _user(account="svc-backup", oid=SVC_OID)])]
    ev = _ev((await get_incident(_OneIncident(alerts), "4410"))[0])
    assert ev["host_ids"] == f"ws-01.corp.example: {WS_ID}"
    assert ev["account_ids"] == f"svc-backup: {SVC_OID}"
