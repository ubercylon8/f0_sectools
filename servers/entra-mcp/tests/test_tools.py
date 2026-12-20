import re

import httpx
import pytest
import respx
from f0_entra_mcp.tools import (
    _ca_flags,
    get_user_risk,
    list_conditional_access_policies,
    list_privileged_role_assignments,
    list_risk_detections,
    list_risky_users,
)
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.graph import GraphClient

CFG = PlatformConfig(tenant_id="t", client_id="c", client_secret="s")
TOKEN_URL = "https://login.microsoftonline.com/t/oauth2/v2.0/token"
GRAPH = "https://graph.microsoft.com/v1.0"


def _token(router):
    router.post(TOKEN_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    )


@pytest.mark.asyncio
async def test_list_risky_users_maps_to_findings():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskyUsers").mock(
            return_value=httpx.Response(
                200,
                json={"value": [{"id": "u1", "userPrincipalName": "ada@corp.com",
                                 "riskLevel": "high", "riskState": "atRisk"}]},
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_risky_users(gc)
    assert findings[0].finding_type.value == "risk"
    assert findings[0].severity.value == "high"
    assert findings[0].entity.name == "ada@corp.com"


@pytest.mark.asyncio
async def test_list_risky_users_403_returns_permission_finding():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskyUsers").mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await list_risky_users(gc)
    assert findings[0].finding_type.value == "posture"
    assert "IdentityRiskyUser.Read.All" in findings[0].title


@pytest.mark.asyncio
async def test_list_risky_users_429_returns_rate_limited():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskyUsers").mock(
            return_value=httpx.Response(
                429, headers={"Retry-After": "0"}, json={"error": {"message": "Too many requests"}}
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_risky_users(gc)
    assert findings[0].finding_type.value == "posture"
    assert "Rate limited" in findings[0].title


@pytest.mark.asyncio
async def test_list_risk_detections_maps():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskDetections").mock(
            return_value=httpx.Response(
                200,
                json={"value": [{"id": "d1", "riskEventType": "unfamiliarFeatures",
                                 "riskLevel": "medium", "userPrincipalName": "bob@corp.com",
                                 "detectedDateTime": "2026-07-14T10:00:00Z"}]},
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_risk_detections(gc)
    assert findings[0].finding_type.value == "risk"
    assert "unfamiliarFeatures" in findings[0].title
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["detected_at"] == "2026-07-14T10:00:00Z"  # keyed as a time, not bare "detected"


@pytest.mark.asyncio
async def test_list_risky_users_single_page_not_paginated():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        page2 = router.get(
            GRAPH + "/identityProtection/riskyUsers", params={"$skiptoken": "x"}
        ).mock(
            return_value=httpx.Response(200, json={"value": [{"id": "999", "riskLevel": "high"}]})
        )
        router.get(GRAPH + "/identityProtection/riskyUsers", params={"$top": "25"}).mock(
            return_value=httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "u1", "userPrincipalName": "a@x", "riskLevel": "high",
                         "riskState": "atRisk"}
                    ],
                    "@odata.nextLink": GRAPH + "/identityProtection/riskyUsers?$skiptoken=x",
                },
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_risky_users(gc, limit=25)
    assert not page2.called
    assert any("more results available" in f.title for f in findings)


@pytest.mark.asyncio
async def test_list_risk_detections_single_page_not_paginated():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        page2 = router.get(
            GRAPH + "/identityProtection/riskDetections", params={"$skiptoken": "x"}
        ).mock(
            return_value=httpx.Response(200, json={"value": [{"id": "999", "riskLevel": "high"}]})
        )
        router.get(GRAPH + "/identityProtection/riskDetections", params={"$top": "25"}).mock(
            return_value=httpx.Response(
                200,
                json={
                    "value": [
                        {"id": "d1", "userPrincipalName": "a@x", "riskEventType": "anon",
                         "riskLevel": "high"}
                    ],
                    "@odata.nextLink": GRAPH + "/identityProtection/riskDetections?$skiptoken=x",
                },
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_risk_detections(gc, limit=25)
    assert not page2.called
    assert any("more results available" in f.title for f in findings)


@pytest.mark.asyncio
async def test_list_conditional_access_policies_flags_disabled():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identity/conditionalAccess/policies").mock(
            return_value=httpx.Response(
                200,
                json={"value": [
                    {"id": "p1", "displayName": "Require MFA", "state": "enabled"},
                    {"id": "p2", "displayName": "Legacy block", "state": "disabled"},
                ]},
            )
        )
        async with GraphClient(CFG) as gc:
            findings = await list_conditional_access_policies(gc)
    disabled = [f for f in findings if "Legacy block" in f.title]
    assert disabled and disabled[0].severity.value == "medium"


@pytest.mark.asyncio
async def test_list_privileged_role_assignments_maps():
    # Graph allows only ONE $expand per query, so role names come from a separate
    # roleDefinitions lookup and only `principal` is expanded on the assignments.
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/roleManagement/directory/roleDefinitions").mock(
            return_value=httpx.Response(
                200, json={"value": [{"id": "rd1", "displayName": "Global Administrator"}]}
            )
        )
        router.get(GRAPH + "/roleManagement/directory/roleAssignments").mock(
            return_value=httpx.Response(
                200,
                json={"value": [{
                    "id": "ra1",
                    "roleDefinitionId": "rd1",
                    "principal": {"userPrincipalName": "admin@corp.com", "id": "u9"},
                }]},
            )
        )
        router.get(GRAPH + ELIGIBLE).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            findings = await list_privileged_role_assignments(gc)
    # The summary leads; the first row follows it.
    assert findings[0].title.startswith("Role assignments:")
    assert findings[1].finding_type.value == "posture"
    assert findings[1].severity.value == "high"
    assert "Global Administrator" in findings[1].title


@pytest.mark.asyncio
async def test_list_privileged_role_assignments_bounds_and_notes():
    # A large assignment set must not dump hundreds of findings past a small
    # model's runtime output cap: return one bounded page (default 25) + a
    # "more available" note, criticals first.
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/roleManagement/directory/roleDefinitions").mock(
            return_value=httpx.Response(
                200,
                json={"value": [
                    {"id": "rd1", "displayName": "Global Administrator"},
                    {"id": "rd2", "displayName": "Message Center Reader"},
                ]},
            )
        )
        assignments = [
            {"id": f"crit{i}", "roleDefinitionId": "rd1",
             "principal": {"userPrincipalName": f"admin{i}@corp.com", "id": f"c{i}"}}
            for i in range(5)
        ] + [
            {"id": f"reg{i}", "roleDefinitionId": "rd2",
             "principal": {"userPrincipalName": f"user{i}@corp.com", "id": f"u{i}"}}
            for i in range(25)
        ]
        router.get(GRAPH + "/roleManagement/directory/roleAssignments").mock(
            return_value=httpx.Response(200, json={"value": assignments})
        )
        router.get(GRAPH + ELIGIBLE).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            findings = await list_privileged_role_assignments(gc)
    # Summary + 25 rows (default limit) + 1 note carrying the real total of 30.
    assert len(findings) == 27
    note = findings[-1]
    assert note.severity.value == "info"
    assert note.title.startswith("Showing 25 of 30")
    shown = findings[1:26]
    assert all(f.severity.value == "high" for f in shown[:5])  # criticals first
    assert all("more results" not in f.title.lower() for f in shown)



def _captured_params(router, path: str) -> dict[str, str]:
    """Query params the tool actually sent to Graph, for the last call to `path`.

    Must be called INSIDE the respx.mock block — the context manager clears
    router.calls on exit.
    """
    for call in reversed(router.calls):
        if path in str(call.request.url):
            return dict(call.request.url.params)
    raise AssertionError(f"no request captured for {path}")


@pytest.mark.asyncio
async def test_list_risky_users_defaults_to_active_and_newest_first():
    # Entra keeps dismissed/remediated users in riskyUsers forever. Without a
    # riskState filter and a recency order, a real tenant's first page was 64%
    # already-handled entries with a median age over five years, burying a
    # one-day-old live risk.
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskyUsers").mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            await list_risky_users(gc)
        params = _captured_params(router, "/identityProtection/riskyUsers")
    assert params["$filter"] == "riskState eq 'atRisk' or riskState eq 'confirmedCompromised'"
    assert params["$orderby"] == "riskLastUpdatedDateTime desc"


@pytest.mark.asyncio
async def test_list_risky_users_state_all_drops_the_filter_but_keeps_order():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskyUsers").mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            await list_risky_users(gc, state="all")
        params = _captured_params(router, "/identityProtection/riskyUsers")
    assert "$filter" not in params          # history stays reachable
    assert params["$orderby"] == "riskLastUpdatedDateTime desc"  # still newest-first


@pytest.mark.asyncio
async def test_list_risk_detections_defaults_to_active_and_newest_first():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskDetections").mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            await list_risk_detections(gc)
        params = _captured_params(router, "/identityProtection/riskDetections")
    assert params["$filter"] == "riskState eq 'atRisk' or riskState eq 'confirmedCompromised'"
    assert params["$orderby"] == "detectedDateTime desc"  # detections order by detection time


@pytest.mark.asyncio
async def test_list_risk_detections_state_all_drops_the_filter():
    with respx.mock as router:
        _token(router)
        router.get(GRAPH + "/identityProtection/riskDetections").mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            await list_risk_detections(gc, state="all")
        params = _captured_params(router, "/identityProtection/riskDetections")
    assert "$filter" not in params
    assert params["$orderby"] == "detectedDateTime desc"


# --- get_user_risk -----------------------------------------------------------

UID = "11111111-2222-3333-4444-555555555555"
RISKY = GRAPH + "/identityProtection/riskyUsers"
DETECTIONS = GRAPH + "/identityProtection/riskDetections"
USERS = GRAPH + "/users"


def _requested(router) -> list[tuple[str, dict[str, str]]]:
    """(path, params) of every Graph call made, token calls excluded."""
    return [
        (call.request.url.path, dict(call.request.url.params))
        for call in router.calls
        if "login.microsoftonline.com" not in str(call.request.url)
    ]


def _ev(finding) -> dict[str, str]:
    return {e.key: e.value for e in finding.evidence}


def _detection(i: int) -> dict:
    return {"id": f"d{i}", "riskEventType": "anonymizedIPAddress", "riskLevel": "high",
            "riskState": "atRisk", "userId": UID, "userPrincipalName": "ada@corp.example",
            "detectedDateTime": f"2026-12-0{(i % 9) + 1}T10:00:00Z"}


@pytest.mark.asyncio
async def test_at_risk_user_by_name_leads_with_a_summary_then_detections():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "id": UID, "userPrincipalName": "ada@corp.example", "riskLevel": "high",
            "riskState": "atRisk", "riskLastUpdatedDateTime": "2026-12-05T08:00:00Z"}]}))
        router.get(DETECTIONS).mock(
            return_value=httpx.Response(200, json={"value": [_detection(1), _detection(2)]})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "  ada@corp.example ")
        reqs = _requested(router)
    head = findings[0]
    assert head.finding_type.value == "risk" and head.severity.value == "high"
    assert head.title == "At risk: ada@corp.example"
    assert head.entity.kind.value == "user" and head.entity.id == UID
    assert head.evidence[0].key == "part" and head.evidence[0].value == "summary"
    ev = _ev(head)
    assert ev["risk_level"] == "high" and ev["risk_state"] == "atRisk"
    assert ev["risk_updated"] == "2026-12-05T08:00:00Z" and ev["active_detections"] == "2"
    assert len(findings) == 3 and all("Risk detection" in f.title for f in findings[1:])
    # risk read is a filtered collection; detections filter on the id AND the active states
    assert reqs[0][1]["$filter"] == "userPrincipalName eq 'ada@corp.example'"
    det = reqs[1][1]
    assert det["$filter"] == (
        f"userId eq '{UID}' and (riskState eq 'atRisk' or riskState eq 'confirmedCompromised')"
    )
    assert det["$orderby"] == "detectedDateTime desc"


@pytest.mark.asyncio
async def test_at_risk_user_by_object_id_uses_the_record_path():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + UID).mock(return_value=httpx.Response(200, json={
            "id": UID, "userPrincipalName": "ada@corp.example", "riskLevel": "medium",
            "riskState": "confirmedCompromised"}))
        router.get(DETECTIONS).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, UID.upper())
    assert findings[0].title == "At risk: ada@corp.example"
    assert findings[0].severity.value == "medium"
    assert _ev(findings[0])["active_detections"] == "0" and len(findings) == 1


@pytest.mark.asyncio
async def test_detections_are_capped_at_ten():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "id": UID, "userPrincipalName": "ada@corp.example", "riskLevel": "high",
            "riskState": "atRisk"}]}))
        router.get(DETECTIONS).mock(return_value=httpx.Response(
            200, json={"value": [_detection(i) for i in range(11)]}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
        top = _requested(router)[1][1]["$top"]
    assert top == "11"
    assert len(findings) == 11  # summary + ten rows
    assert _ev(findings[0])["active_detections"] == "10+"


@pytest.mark.asyncio
async def test_exactly_ten_detections_is_a_true_ten():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "id": UID, "userPrincipalName": "ada@corp.example", "riskState": "atRisk"}]}))
        router.get(DETECTIONS).mock(return_value=httpx.Response(
            200, json={"value": [_detection(i) for i in range(10)]}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    assert _ev(findings[0])["active_detections"] == "10" and len(findings) == 11


@pytest.mark.asyncio
async def test_failed_detections_read_keeps_the_at_risk_answer():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "id": UID, "userPrincipalName": "ada@corp.example", "riskLevel": "high",
            "riskState": "atRisk"}]}))
        router.get(DETECTIONS).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    assert len(findings) == 1
    assert findings[0].title == "At risk: ada@corp.example"
    assert _ev(findings[0])["active_detections"] == "not read"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "state", ["remediated", "dismissed", "confirmedSafe", "none", "someFutureState"]
)
async def test_record_with_no_active_risk_shows_the_state_as_graph_spells_it(state):
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "id": UID, "userPrincipalName": "ada@corp.example", "riskLevel": "high",
            "riskState": state, "riskLastUpdatedDateTime": "2026-01-02T03:04:05Z"}]}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
        reqs = _requested(router)
    assert len(findings) == 1 and len(reqs) == 1  # no detections, no user read
    f = findings[0]
    assert f.finding_type.value == "posture" and f.severity.value == "info"
    assert f.title == "No active risk: ada@corp.example"
    assert f.evidence[0].value == "summary"
    assert _ev(f)["risk_state"] == state
    assert _ev(f)["risk_updated"] == "2026-01-02T03:04:05Z"


@pytest.mark.asyncio
async def test_no_record_but_user_exists():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": [
            {"id": UID, "userPrincipalName": "ada@corp.example"}]}))
        router.get(RISKY + "/" + UID).mock(  # the by-id re-check: still no record
            return_value=httpx.Response(404, json={"error": {"message": "nf"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
        reqs = _requested(router)
    f = findings[0]
    assert len(findings) == 1 and f.finding_type.value == "posture"
    assert f.title == "No active risk: ada@corp.example"
    assert _ev(f)["risk_state"] == "none" and f.entity.id == UID
    assert reqs[1] == ("/v1.0/users", {
        "$filter": "userPrincipalName eq 'ada@corp.example'",
        "$select": "id,userPrincipalName", "$top": "1"})


@pytest.mark.asyncio
async def test_no_record_and_user_read_denied():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    f = findings[0]
    assert f.title == "No risk record for ada@corp.example; could not confirm the user exists"
    assert f.severity.value == "info" and f.finding_type.value == "posture"
    assert _ev(f)["risk_state"] == "none" and _ev(f)["user_lookup"] == "not permitted"


@pytest.mark.asyncio
async def test_no_such_user_by_name_has_no_entity():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ghost@corp.example")
    f = findings[0]
    assert len(findings) == 1 and f.title == "No Entra user ghost@corp.example"
    assert _ev(f)["user_lookup"] == "not found" and f.entity is None
    assert f.severity.value == "info" and f.finding_type.value == "posture"


@pytest.mark.asyncio
async def test_no_such_user_by_object_id_404s_fall_through():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + UID).mock(
            return_value=httpx.Response(404, json={"error": {"message": "not found"}})
        )
        router.get(USERS + "/" + UID).mock(
            return_value=httpx.Response(404, json={"error": {"message": "not found"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, UID)
        reqs = _requested(router)
    assert findings[0].title == f"No Entra user {UID}"
    assert reqs[1] == (f"/v1.0/users/{UID}", {"$select": "id,userPrincipalName"})


@pytest.mark.asyncio
async def test_risk_read_403_maps_to_a_permission_finding():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    assert len(findings) == 1 and "IdentityRiskyUser.Read.All" in findings[0].title


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["jdoe", "CORP\\jdoe", "", "   ", "a b@corp.example"])
async def test_account_name_makes_no_graph_call(bad):
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, bad)
        assert _requested(router) == []
    f = findings[0]
    assert len(findings) == 1 and f.entity is None and list(_ev(f)) == ["part"]
    assert f.title == (
        f"Cannot look up '{bad.strip()}': give a sign-in name (name@domain) or an object id"
    )


@pytest.mark.asyncio
async def test_cannot_look_up_echo_is_truncated_to_80_characters():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "x" * 200)
    assert "'" + "x" * 80 + "'" in findings[0].title and "x" * 81 not in findings[0].title


@pytest.mark.asyncio
async def test_quote_in_a_sign_in_name_is_doubled():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            await get_user_risk(gc, "o'brien@corp.example")
        reqs = _requested(router)
    assert reqs[0][1]["$filter"] == "userPrincipalName eq 'o''brien@corp.example'"
    assert reqs[1][1]["$filter"] == "userPrincipalName eq 'o''brien@corp.example'"


@pytest.mark.asyncio
async def test_guest_style_name_is_only_ever_a_filter_value_never_a_path():
    name = "a.b_partner.example#EXT#@corp.example"
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            await get_user_risk(gc, name)
        reqs = _requested(router)
    assert [p for p, _ in reqs] == ["/v1.0/identityProtection/riskyUsers", "/v1.0/users"]
    assert all("EXT" not in p and "partner" not in p for p, _ in reqs)
    assert all(q["$filter"] == f"userPrincipalName eq '{name}'" for _, q in reqs)


@pytest.mark.asyncio
async def test_server_registers_get_user_risk():
    from f0_entra_mcp import server

    tools = {t.name: t for t in await server.mcp.list_tools()}
    assert "get_user_risk" in tools
    props = tools["get_user_risk"].input_schema["properties"]
    assert list(props) == ["user"] and props["user"]["type"] == "string"


# --- get_user_risk, fix round 1 ----------------------------------------------

HEXID = "abcdef01-2345-6789-abcd-ef0123456789"


@pytest.mark.asyncio
async def test_by_guid_record_without_id_falls_back_to_the_input_id():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + HEXID).mock(return_value=httpx.Response(200, json={
            "userPrincipalName": "ada@corp.example", "riskLevel": "high", "riskState": "atRisk"}))
        router.get(DETECTIONS).mock(
            return_value=httpx.Response(200, json={"value": [_detection(1)]})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, HEXID)
        reqs = _requested(router)
    assert reqs[1][1]["$filter"].startswith(f"userId eq '{HEXID}' and ")
    assert findings[0].entity.id == HEXID
    assert _ev(findings[0])["active_detections"] == "1"


@pytest.mark.asyncio
async def test_by_name_record_without_id_does_not_query_detections():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "userPrincipalName": "ada@corp.example", "riskLevel": "high",
            "riskState": "atRisk"}]}))
        det = router.get(DETECTIONS).mock(
            return_value=httpx.Response(200, json={"value": []})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    assert not det.called
    assert len(findings) == 1 and findings[0].title == "At risk: ada@corp.example"
    assert _ev(findings[0])["active_detections"] == "not read"


@pytest.mark.asyncio
async def test_upper_case_hex_object_id_is_accepted_and_uses_the_record_path():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + HEXID.upper()).mock(return_value=httpx.Response(200, json={
            "id": HEXID, "userPrincipalName": "ada@corp.example", "riskState": "dismissed"}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, HEXID.upper())
        reqs = _requested(router)
    assert reqs[0][0] == f"/v1.0/identityProtection/riskyUsers/{HEXID.upper()}"
    assert findings[0].title == "No active risk: ada@corp.example"


@pytest.mark.asyncio
async def test_by_id_risk_404_then_user_exists():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + UID).mock(
            return_value=httpx.Response(404, json={"error": {"message": "nf"}})
        )
        router.get(USERS + "/" + UID).mock(return_value=httpx.Response(
            200, json={"id": UID, "userPrincipalName": "ada@corp.example"}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, UID)
    assert len(findings) == 1 and findings[0].title == "No active risk: ada@corp.example"
    assert _ev(findings[0])["risk_state"] == "none"


@pytest.mark.asyncio
async def test_by_id_risk_403_maps_to_a_permission_finding():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + UID).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, UID)
        reqs = _requested(router)
    assert len(findings) == 1 and "IdentityRiskyUser.Read.All" in findings[0].title
    assert len(reqs) == 1


@pytest.mark.asyncio
async def test_by_id_risk_500_propagates():
    from f0_sectools_core.auth.graph import GraphError

    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + UID).mock(
            return_value=httpx.Response(500, json={"error": {"message": "boom"}})
        )
        async with GraphClient(CFG) as gc:
            with pytest.raises(GraphError):
                await get_user_risk(gc, UID)


@pytest.mark.asyncio
async def test_by_id_user_read_403_is_could_not_confirm():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + UID).mock(
            return_value=httpx.Response(404, json={"error": {"message": "nf"}})
        )
        router.get(USERS + "/" + UID).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, UID)
    f = findings[0]
    assert f.title == f"No risk record for {UID}; could not confirm the user exists"
    assert _ev(f)["user_lookup"] == "not permitted" and _ev(f)["risk_state"] == "none"


@pytest.mark.asyncio
async def test_record_without_upn_titles_with_the_input():
    with respx.mock as router:
        _token(router)
        router.get(RISKY + "/" + UID).mock(return_value=httpx.Response(200, json={
            "id": UID, "riskState": "remediated"}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, UID)
    assert findings[0].title == f"No active risk: {UID}"


@pytest.mark.asyncio
async def test_name_containing_a_newline_makes_no_graph_call():
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example\nx@corp.example")
        assert _requested(router) == []
    assert findings[0].title.startswith("Cannot look up '")


# --- list_privileged_role_assignments: leads with the counts -----------------------

DEFS = GRAPH + "/roleManagement/directory/roleDefinitions"
ASSIGNED = GRAPH + "/roleManagement/directory/roleAssignments"
ELIGIBLE = "/roleManagement/directory/roleEligibilitySchedules"
ROLE_DEFS = [
    {"id": "rd-ga", "displayName": "Global Administrator"},
    {"id": "rd-sec", "displayName": "Security Administrator"},
    {"id": "rd-app", "displayName": "Application Administrator"},
    {"id": "rd-msg", "displayName": "Message Center Reader"},
]


def _assignment(i: str, role: str, principal_id: str, kind: str = "user") -> dict:
    return {
        "id": f"ra-{i}", "roleDefinitionId": role, "principalId": principal_id,
        "principal": {
            "@odata.type": f"#microsoft.graph.{kind}", "id": principal_id,
            "displayName": f"Name {principal_id}",
            **({"userPrincipalName": f"{principal_id}@corp.example"} if kind == "user" else {}),
        },
    }


def _roles_router(router, assignments, eligible=None, eligible_status=200):
    """Mock the three reads; `eligible` is the list of schedules."""
    _token(router)
    router.get(DEFS).mock(return_value=httpx.Response(200, json={"value": ROLE_DEFS}))
    router.get(ASSIGNED).mock(return_value=httpx.Response(200, json={"value": assignments}))
    if eligible_status != 200:
        router.get(GRAPH + ELIGIBLE).mock(
            return_value=httpx.Response(eligible_status, json={"error": {"message": "nope"}})
        )
    else:
        router.get(GRAPH + ELIGIBLE).mock(
            return_value=httpx.Response(200, json={"value": eligible or []})
        )


async def _roles(router, assignments, limit=25, **kw):
    _roles_router(router, assignments, **kw)
    async with GraphClient(CFG) as gc:
        return await list_privileged_role_assignments(gc, limit)


@pytest.mark.asyncio
async def test_summary_counts_come_from_every_assignment_not_the_page():
    ga = [_assignment(str(i), "rd-ga", f"p{i}") for i in range(31)]
    with respx.mock as router:
        findings = await _roles(router, ga, limit=10, eligible=[{"id": "e1"}])
    head, rows, note = findings[0], findings[1:-1], findings[-1]
    assert _ev(head)["holders_global_administrator"] == "31"
    assert _ev(head)["assignments_total"] == "31"
    assert len(rows) == 10
    assert note.title.startswith("Showing 10 of 31")
    assert _ev(note) == {"part": "note", "shown": "10", "total": "31"}
    # The title says what is counted and carries no page size.
    assert head.title == "Role assignments: 31 active assignments, 31 Global Administrators"


@pytest.mark.asyncio
async def test_summary_evidence_keys_and_order():
    data = [
        _assignment("1", "rd-ga", "a"), _assignment("2", "rd-app", "a"),
        _assignment("3", "rd-sec", "b"), _assignment("4", "rd-msg", "c"),
    ]
    with respx.mock as router:
        head = (await _roles(router, data, eligible=[{"id": "e"}, {"id": "f"}]))[0]
    assert [e.key for e in head.evidence] == [
        "part", "assignments_total", "holders_global_administrator",
        "holders_application_administrator", "holders_security_administrator",
        "multi_role_principals", "group_holders", "eligible_assignments",
    ]
    assert _ev(head) == {
        "part": "summary", "assignments_total": "4", "holders_global_administrator": "1",
        "holders_application_administrator": "1", "holders_security_administrator": "1",
        "multi_role_principals": "1", "group_holders": "0", "eligible_assignments": "2",
    }


@pytest.mark.asyncio
async def test_summary_counts_distinct_principals():
    data = [
        _assignment("1", "rd-ga", "same"), _assignment("2", "rd-ga", "same"),
        _assignment("3", "rd-ga", "other"),
    ]
    with respx.mock as router:
        head = (await _roles(router, data))[0]
    assert _ev(head)["assignments_total"] == "3"
    assert _ev(head)["holders_global_administrator"] == "2"


@pytest.mark.asyncio
async def test_multi_role_principals():
    data = [
        _assignment("1", "rd-ga", "a"), _assignment("2", "rd-sec", "a"),   # two critical roles
        _assignment("3", "rd-ga", "b"), _assignment("4", "rd-ga", "b"),    # same role twice
        _assignment("5", "rd-ga", "c"), _assignment("6", "rd-msg", "c"),   # one critical only
    ]
    with respx.mock as router:
        head = (await _roles(router, data))[0]
    assert _ev(head)["multi_role_principals"] == "1"


@pytest.mark.asyncio
async def test_group_holder_is_counted_once_and_marked():
    data = [
        _assignment("1", "rd-ga", "g1", kind="group"),
        _assignment("2", "rd-sec", "g1", kind="group"),
        _assignment("3", "rd-ga", "u1"),
        _assignment("4", "rd-msg", "g2", kind="group"),   # not a critical role
    ]
    with respx.mock as router:
        findings = await _roles(router, data)
    head = findings[0]
    assert _ev(head)["group_holders"] == "1"
    assert _ev(head)["holders_global_administrator"] == "2"
    assert "members are not counted" in head.recommended_action.summary
    titles = [f.title for f in findings[1:]]
    assert any(t.endswith("(group)") for t in titles)
    assert not any(t.endswith("(group)") for t in titles if "u1@" in t)


@pytest.mark.asyncio
async def test_eligible_count_when_readable():
    with respx.mock as router:
        head = (await _roles(
            router, [_assignment("1", "rd-ga", "a")],
            eligible=[{"id": "1"}, {"id": "2"}, {"id": "3"}],
        ))[0]
    assert _ev(head)["eligible_assignments"] == "3"


@pytest.mark.asyncio
async def test_eligible_not_read_on_403_names_the_permissions_and_the_licence():
    with respx.mock as router:
        findings = await _roles(router, [_assignment("1", "rd-ga", "a")], eligible_status=403)
    head = findings[0]
    assert _ev(head)["eligible_assignments"] == "not read"
    hint = head.recommended_action.summary
    assert "RoleEligibilitySchedule.Read.Directory or RoleManagement.Read.Directory" in hint
    assert "PIM licence (Entra ID P2 or Governance)" in hint
    assert "is missing" not in hint
    assert len(findings) == 2  # the tool still returns its rows


@pytest.mark.asyncio
async def test_eligible_read_failing_otherwise_is_not_read_and_does_not_fail_the_tool():
    with respx.mock as router:
        findings = await _roles(router, [_assignment("1", "rd-ga", "a")], eligible_status=500)
    head = findings[0]
    assert _ev(head)["eligible_assignments"] == "not read"
    hint = head.recommended_action.summary
    assert "failed" in hint and "RoleEligibilitySchedule.Read.Directory" not in hint
    assert len(findings) == 2


@pytest.mark.asyncio
async def test_summary_is_first_and_not_a_row():
    from f0_sectools_core.paging import is_row
    data = [_assignment(str(i), "rd-ga", f"p{i}") for i in range(3)]
    with respx.mock as router:
        findings = await _roles(router, data, limit=2)
    assert not is_row(findings[0]) and _ev(findings[0])["part"] == "summary"
    assert all(is_row(f) for f in findings[1:-1])
    assert not is_row(findings[-1]) and _ev(findings[-1])["part"] == "note"
    # limit bounds the rows only
    assert len(findings) == 1 + 2 + 1


@pytest.mark.asyncio
async def test_no_note_when_everything_fits():
    with respx.mock as router:
        findings = await _roles(router, [_assignment(str(i), "rd-ga", f"p{i}") for i in range(3)])
    assert len(findings) == 4
    assert all(_ev(f).get("part") != "note" for f in findings)


@pytest.mark.asyncio
async def test_empty_tenant_is_one_summary_of_zeros():
    with respx.mock as router:
        findings = await _roles(router, [])
    assert len(findings) == 1
    assert _ev(findings[0]) == {
        "part": "summary", "assignments_total": "0", "holders_global_administrator": "0",
        "multi_role_principals": "0", "group_holders": "0", "eligible_assignments": "0",
    }
    assert "0 active assignments" in findings[0].title


@pytest.mark.asyncio
async def test_a_403_on_the_assignments_read_has_no_summary():
    with respx.mock as router:
        _token(router)
        router.get(DEFS).mock(return_value=httpx.Response(200, json={"value": ROLE_DEFS}))
        router.get(ASSIGNED).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await list_privileged_role_assignments(gc)
    assert len(findings) == 1
    assert "RoleManagement.Read.Directory" in findings[0].title


# ---- conditional access: each policy says what it does ----------------------------------

CA = GRAPH + "/identity/conditionalAccess/policies"


def _policy(name="P", state="enabled", controls=None, operator="OR", strength=None,
            include=("All",), excl_users=(), excl_groups=(), excl_roles=(), apps=("all",),
            applications=None, **conditions):
    """A policy for all users on all applications unless said otherwise.

    `applications` replaces the whole `conditions.applications` object; any other keyword
    is a further `conditions` field (signInRiskLevels, locations, ...).
    """
    return {
        "id": f"id-{name}", "displayName": name, "state": state,
        "conditions": {
            "users": {"includeUsers": list(include), "excludeUsers": list(excl_users),
                      "excludeGroups": list(excl_groups), "excludeRoles": list(excl_roles)},
            "applications": (
                {"includeApplications": ["All"]} if applications is None else applications
            ),
            "clientAppTypes": list(apps),
            **conditions,
        },
        "grantControls": {"operator": operator, "builtInControls": list(controls or []),
                          "authenticationStrength": strength},
    }


async def _ca(policies):
    with respx.mock as router:
        _token(router)
        router.get(CA).mock(return_value=httpx.Response(200, json={"value": policies}))
        async with GraphClient(CFG) as gc:
            return await list_conditional_access_policies(gc)


def _ca_row(findings, name):
    return _ev([f for f in findings if f.entity and f.entity.name == name][0])


def test_requires_mfa_true_and_false():
    assert _ca_flags(_policy(controls=["mfa"]))["requires_mfa"] == "true"
    assert _ca_flags(_policy(controls=["compliantDevice"]))["requires_mfa"] == "false"
    assert _ca_flags(_policy(controls=["block"]))["requires_mfa"] == "false"


def test_authentication_strength_counts_as_mfa():
    f = _ca_flags(_policy(strength={"id": "x"}))
    assert f["requires_mfa"] == "true"
    assert f["grant_controls"] == "authentication strength"


def test_operator_decides_whether_mfa_is_required():
    f = _ca_flags(_policy(controls=["mfa", "compliantDevice"], operator="OR"))
    assert f["requires_mfa"] == "false" and f["grant_controls"] == "mfa OR compliantDevice"
    f = _ca_flags(_policy(controls=["mfa", "compliantDevice"], operator="AND"))
    assert f["requires_mfa"] == "true" and f["grant_controls"] == "mfa AND compliantDevice"
    f = _ca_flags(_policy(controls=["mfa"], operator="OR", strength={"id": "x"}))
    assert f["requires_mfa"] == "true" and f["grant_controls"] == "mfa OR authentication strength"
    p = _policy(controls=["mfa", "compliantDevice"])
    p["grantControls"]["operator"] = None
    assert _ca_flags(p)["requires_mfa"] == "true"


def test_all_users_true_and_false_and_excluded_counts():
    assert _ca_flags(_policy(include=["All"]))["all_users"] == "true"
    assert _ca_flags(_policy(include=["GuestsOrExternalUsers"]))["all_users"] == "false"
    f = _ca_flags(_policy(excl_users=["a", "b"], excl_groups=["g"], excl_roles=["r"]))
    assert f["excluded"] == "4" and f["all_users"] == "true"


def test_client_apps_listed_or_all():
    assert _ca_flags(_policy(apps=["exchangeActiveSync", "other"]))["client_apps"] == (
        "exchangeActiveSync, other"
    )
    assert _ca_flags(_policy(apps=[]))["client_apps"] == "all"
    assert _ca_flags(_policy(apps=["all", "browser"]))["client_apps"] == "all"


def test_blocks_legacy_auth_true_and_false():
    legacy = _policy(controls=["block"], apps=["exchangeActiveSync", "other"])
    assert _ca_flags(legacy)["blocks_legacy_auth"] == "true"
    assert _ca_flags(_policy(controls=["mfa"], apps=["other"]))["blocks_legacy_auth"] == "false"
    mixed = _policy(controls=["block"], apps=["other", "browser"])
    assert _ca_flags(mixed)["blocks_legacy_auth"] == "false"


def test_block_for_all_client_apps_is_not_a_legacy_block():
    assert _ca_flags(_policy(controls=["block"], apps=["all"]))["blocks_legacy_auth"] == "false"
    assert _ca_flags(_policy(controls=["block"], apps=[]))["blocks_legacy_auth"] == "false"


@pytest.mark.parametrize("policy", [
    {"displayName": "x", "state": "enabled"},
    {"displayName": "x", "state": "enabled", "conditions": None, "grantControls": None},
    {"displayName": "x", "state": "enabled", "conditions": {"users": None},
     "grantControls": {"builtInControls": None}},
    {"displayName": "x", "state": "enabled", "conditions": "odd", "grantControls": [1]},
    {"displayName": "x", "state": "enabled", "conditions": {"users": {"includeUsers": "All"}},
     "grantControls": {"builtInControls": [3, None]}},
])
def test_odd_policy_shapes_read_as_the_empty_case(policy):
    assert _ca_flags(policy) == {
        "grant_controls": "none", "requires_mfa": "false", "all_users": "false",
        "excluded": "0", "all_apps": "false", "conditions": "none", "client_apps": "all",
        "blocks_legacy_auth": "false",
    }


@pytest.mark.asyncio
async def test_policy_with_no_conditions_block_does_not_crash():
    findings = await _ca([{"id": "p", "displayName": "Bare", "state": "enabled"}])
    assert _ca_row(findings, "Bare") == {
        "state": "enabled", "grant_controls": "none", "requires_mfa": "false",
        "all_users": "false", "excluded": "0", "all_apps": "false", "conditions": "none",
        "client_apps": "all", "blocks_legacy_auth": "false",
    }


@pytest.mark.asyncio
async def test_rows_carry_evidence_in_order():
    findings = await _ca([_policy("A", controls=["mfa"])])
    row = findings[1]
    assert [e.key for e in row.evidence] == [
        "state", "grant_controls", "requires_mfa", "all_users", "excluded", "all_apps",
        "conditions", "client_apps", "blocks_legacy_auth",
    ]
    assert row.title == "CA policy: A [enabled]"


@pytest.mark.asyncio
async def test_report_only_mfa_policy_is_not_counted_as_enforced():
    findings = await _ca([
        _policy("RO", state="enabledForReportingButNotEnforced", controls=["mfa"]),
        _policy("Off", state="disabled", controls=["block"], apps=["other"]),
    ])
    row = _ca_row(findings, "RO")
    assert row["requires_mfa"] == "true" and row["all_users"] == "true"
    s = _ev(findings[0])
    assert s["enabled_mfa_all_users"] == "0" and s["enabled_blocking_legacy_auth"] == "0"


@pytest.mark.asyncio
async def test_summary_counts_by_state():
    from f0_sectools_core.paging import is_row

    findings = await _ca([
        _policy("A", controls=["mfa"]),
        _policy("B", controls=["block"], apps=["exchangeActiveSync", "other"]),
        _policy("C", controls=["mfa"], include=["g"]),
        _policy("D", state="enabledForReportingButNotEnforced", controls=["mfa"]),
        _policy("E", state="disabled"),
        _policy("F", state="somethingNew"),
    ])
    head = findings[0]
    assert not is_row(head) and len(findings) == 7
    assert _ev(head) == {
        "part": "summary", "policies_total": "6", "enabled": "3", "report_only": "1",
        "disabled": "1", "enabled_mfa_all_users": "1", "enabled_blocking_legacy_auth": "1",
    }
    assert head.title == "Conditional access: 6 policies (3 enabled, 1 report-only, 1 disabled)"


@pytest.mark.asyncio
async def test_zero_policies_is_one_summary_of_zeros():
    findings = await _ca([])
    assert len(findings) == 1
    assert _ev(findings[0])["policies_total"] == "0"
    assert findings[0].title.startswith("Conditional access: 0 policies")


@pytest.mark.asyncio
async def test_a_403_on_the_policy_read_has_no_summary():
    with respx.mock as router:
        _token(router)
        router.get(CA).mock(return_value=httpx.Response(403, json={"error": {"message": "no"}}))
        async with GraphClient(CFG) as gc:
            findings = await list_conditional_access_policies(gc)
    assert len(findings) == 1 and "Policy.Read.All" in findings[0].title


# ---- conditional access: the scope a policy has beyond "all users" -----------------------

def test_all_apps_only_when_the_policy_includes_all_applications():
    assert _ca_flags(_policy())["all_apps"] == "true"
    one_app = _policy(applications={"includeApplications": ["797f4846-ba00-4fd7-ba43-dac1f8"]})
    assert _ca_flags(one_app)["all_apps"] == "false"
    user_action = _policy(applications={"includeApplications": [],
                                        "includeUserActions": ["urn:user:registerdevice"]})
    assert _ca_flags(user_action)["all_apps"] == "false"
    auth_context = _policy(
        applications={"includeAuthenticationContextClassReferences": ["c1"]}
    )
    assert _ca_flags(auth_context)["all_apps"] == "false"
    several = _policy(applications={"includeApplications": ["All", "x"]})
    assert _ca_flags(several)["all_apps"] == "true"
    no_apps = _policy()
    del no_apps["conditions"]["applications"]
    assert _ca_flags(no_apps)["all_apps"] == "false"


def test_conditions_lists_what_narrows_the_policy_in_a_fixed_order():
    assert _ca_flags(_policy())["conditions"] == "none"
    everything = _policy(
        authenticationFlows={"transferMethods": "deviceCodeFlow"},
        devices={"deviceFilter": {"mode": "include", "rule": "x"}},
        platforms={"includePlatforms": ["android"]},
        locations={"includeLocations": ["All"]},
        insiderRiskLevels="elevated",
        userRiskLevels=["high"],
        signInRiskLevels=["high", "medium"],
    )
    assert _ca_flags(everything)["conditions"] == (
        "sign-in risk, user risk, insider risk, locations, platforms, devices, auth flows"
    )
    assert _ca_flags(_policy(locations={"includeLocations": ["All"]}))["conditions"] == "locations"


@pytest.mark.parametrize("empty", [None, [], {}, {"includeLocations": [], "excludeLocations": []},
                                   {"deviceFilter": None}, ""])
def test_an_empty_condition_is_not_a_condition(empty):
    p = _policy(signInRiskLevels=empty, locations=empty, devices=empty)
    assert _ca_flags(p)["conditions"] == "none"


def test_terms_of_use_and_custom_factor_are_named_but_are_not_mfa():
    tou = _policy()
    tou["grantControls"]["termsOfUse"] = ["tou-1"]
    f = _ca_flags(tou)
    assert f["grant_controls"] == "terms of use" and f["requires_mfa"] == "false"
    custom = _policy(controls=["mfa"])
    custom["grantControls"]["customAuthenticationFactors"] = ["cf-1"]
    f = _ca_flags(custom)  # OR: the custom factor alone would do, so MFA is not required
    assert f["grant_controls"] == "mfa OR custom factor" and f["requires_mfa"] == "false"
    custom["grantControls"]["operator"] = "AND"
    assert _ca_flags(custom)["requires_mfa"] == "true"
    only_custom = _policy()
    only_custom["grantControls"]["customAuthenticationFactors"] = ["cf-1"]
    only_custom["grantControls"]["termsOfUse"] = ["tou-1"]
    f = _ca_flags(only_custom)
    assert f["grant_controls"] == "terms of use OR custom factor"
    assert f["requires_mfa"] == "false"


@pytest.mark.asyncio
async def test_only_a_plain_all_users_all_apps_policy_counts_as_mfa_for_all_users():
    findings = await _ca([
        _policy("Plain", controls=["mfa"]),
        _policy("OneApp", controls=["mfa"],
                applications={"includeApplications": ["797f4846-ba00-4fd7-ba43-dac1f8"]}),
        _policy("UserAction", controls=["mfa"],
                applications={"includeUserActions": ["urn:user:registerdevice"]}),
        _policy("RiskBased", controls=["mfa"], signInRiskLevels=["high", "medium"]),
        _policy("Geo", controls=["mfa"], locations={"includeLocations": ["All"],
                                                    "excludeLocations": ["AllTrusted"]}),
        _policy("OffPlain", state="disabled", controls=["mfa"]),
    ])
    head = _ev(findings[0])
    assert head["enabled_mfa_all_users"] == "1"
    assert _ca_row(findings, "Plain")["conditions"] == "none"
    assert _ca_row(findings, "OneApp")["all_apps"] == "false"
    assert _ca_row(findings, "RiskBased")["conditions"] == "sign-in risk"
    assert _ca_row(findings, "Geo")["conditions"] == "locations"
    hint = findings[0].recommended_action.summary
    assert "all users" in hint and "all applications" in hint and "excluded" in hint
    assert "client_apps" not in hint.split("enabled_blocking_legacy_auth")[0]


# --- get_user_risk, final review fixes ---------------------------------------

@pytest.mark.asyncio
async def test_no_global_administrator_still_gets_its_key_with_zero():
    with respx.mock as router:
        head = (await _roles(router, [_assignment("1", "rd-sec", "a")]))[0]
    assert _ev(head)["holders_global_administrator"] == "0"
    assert [e.key for e in head.evidence][:4] == [
        "part", "assignments_total", "holders_global_administrator",
        "holders_security_administrator",
    ]
    assert "0 Global Administrators" in head.title


@pytest.mark.asyncio
async def test_name_filter_misses_but_the_user_exists_so_the_risk_is_read_by_id():
    # e.g. the filter is case-sensitive and the model passed a differently-cased name
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": [
            {"id": UID, "userPrincipalName": "ada@corp.example"}]}))
        router.get(RISKY + "/" + UID).mock(return_value=httpx.Response(200, json={
            "id": UID, "userPrincipalName": "ada@corp.example", "riskLevel": "high",
            "riskState": "atRisk", "riskLastUpdatedDateTime": "2026-12-05T08:00:00Z"}))
        router.get(DETECTIONS).mock(
            return_value=httpx.Response(200, json={"value": [_detection(1)]})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ADA@corp.example")
        paths = [p for p, _ in _requested(router)]
    assert findings[0].title == "At risk: ada@corp.example"
    assert _ev(findings[0])["active_detections"] == "1" and len(findings) == 2
    assert paths == [
        "/v1.0/identityProtection/riskyUsers", "/v1.0/users",
        f"/v1.0/identityProtection/riskyUsers/{UID}", "/v1.0/identityProtection/riskDetections",
    ]


@pytest.mark.asyncio
async def test_by_id_recheck_with_a_record_that_is_not_at_risk():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": [
            {"id": UID, "userPrincipalName": "ada@corp.example"}]}))
        router.get(RISKY + "/" + UID).mock(return_value=httpx.Response(200, json={
            "id": UID, "userPrincipalName": "ada@corp.example", "riskState": "remediated"}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ADA@corp.example")
    assert findings[0].title == "No active risk: ada@corp.example"
    assert _ev(findings[0])["risk_state"] == "remediated"


@pytest.mark.asyncio
async def test_by_id_recheck_404_is_no_active_risk():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": [
            {"id": UID, "userPrincipalName": "ada@corp.example"}]}))
        router.get(RISKY + "/" + UID).mock(
            return_value=httpx.Response(404, json={"error": {"message": "nf"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    assert len(findings) == 1 and findings[0].title == "No active risk: ada@corp.example"
    assert _ev(findings[0])["risk_state"] == "none" and findings[0].entity.id == UID


@pytest.mark.asyncio
async def test_a_user_whose_id_is_not_a_guid_never_reaches_a_path():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": [
            {"id": "../../x", "userPrincipalName": "ada@corp.example"}]}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
        reqs = _requested(router)
    assert len(reqs) == 2 and findings[0].title == "No active risk: ada@corp.example"


@pytest.mark.asyncio
async def test_first_read_hit_costs_no_extra_call():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "id": UID, "userPrincipalName": "ada@corp.example", "riskState": "dismissed"}]}))
        async with GraphClient(CFG) as gc:
            await get_user_risk(gc, "ada@corp.example")
        assert len(_requested(router)) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["@", "a@", "@x", "@corp.example", "ada@"])
async def test_a_name_needs_something_on_both_sides_of_the_at_sign(bad):
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, bad)
        assert _requested(router) == []
    assert findings[0].title.startswith(f"Cannot look up '{bad}'")


@pytest.mark.asyncio
async def test_no_such_user_title_echoes_at_most_80_characters():
    name = "u" * 100 + "@corp.example"
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": []}))
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, name)
    assert findings[0].title == "No Entra user " + name[:80]


@pytest.mark.asyncio
async def test_could_not_confirm_title_echoes_at_most_80_characters():
    name = "u" * 100 + "@corp.example"
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, name)
    assert findings[0].title == (
        f"No risk record for {name[:80]}; could not confirm the user exists"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 429, 500])
async def test_a_failed_existence_read_keeps_the_risk_answer_and_says_so(status):
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(
            return_value=httpx.Response(status, json={"error": {"message": "x"}},
                                        headers={"Retry-After": "0"})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    f = findings[0]
    assert f.title == "No risk record for ada@corp.example; could not confirm the user exists"
    assert _ev(f)["risk_state"] == "none" and _ev(f)["user_lookup"] == "failed"


@pytest.mark.asyncio
async def test_a_non_graph_error_on_the_existence_read_still_propagates():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(side_effect=RuntimeError("bug"))
        async with GraphClient(CFG) as gc:
            with pytest.raises(RuntimeError):
                await get_user_risk(gc, "ada@corp.example")


@pytest.mark.asyncio
async def test_at_risk_answer_says_when_the_detections_were_not_read():
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": [{
            "id": UID, "userPrincipalName": "ada@corp.example", "riskLevel": "high",
            "riskState": "atRisk"}]}))
        router.get(DETECTIONS).mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            findings = await get_user_risk(gc, "ada@corp.example")
    assert "detections were not read" in findings[0].recommended_action.summary
    assert "password reset" in findings[0].recommended_action.summary


# --- identity depth, task 1: follow-ups ---------------------------------------

async def _risk_with_a_failing_recheck(status: int):
    with respx.mock as router:
        _token(router)
        router.get(RISKY).mock(return_value=httpx.Response(200, json={"value": []}))
        router.get(USERS).mock(return_value=httpx.Response(200, json={"value": [
            {"id": UID, "userPrincipalName": "ada@corp.example"}]}))
        router.get(RISKY + "/" + UID).mock(
            return_value=httpx.Response(status, json={"error": {"message": "x"}},
                                        headers={"Retry-After": "0"})
        )
        async with GraphClient(CFG) as gc:
            return await get_user_risk(gc, "ADA@corp.example")


@pytest.mark.asyncio
async def test_user_risk_keeps_its_answer_when_the_recheck_is_denied():
    findings = await _risk_with_a_failing_recheck(403)
    assert len(findings) == 1
    f = findings[0]
    assert f.title == (
        "No risk record found for ada@corp.example by sign-in name; "
        "the re-check by object id was not permitted"
    )
    assert _ev(f)["risk_state"] == "none" and _ev(f)["risk_recheck"] == "not permitted"
    assert f.entity.id == UID and f.entity.name == "ada@corp.example"
    # the read of that permission had just worked: it must not be named as missing
    assert "IdentityRiskyUser" not in f.model_dump_json()


@pytest.mark.asyncio
async def test_user_risk_keeps_its_answer_when_the_recheck_fails():
    findings = await _risk_with_a_failing_recheck(500)
    f = findings[0]
    assert f.title.endswith("the re-check by object id failed")
    assert _ev(f)["risk_recheck"] == "failed"
    assert not f.title.startswith("No active risk")


def test_present_treats_none_string_as_absent():
    from f0_entra_mcp.tools import _present

    assert not _present("none") and not _present("None") and not _present(" none ")
    assert not _present({"transferMethods": "none"})
    assert _present("all") and _present(["None"])
    assert _present({"transferMethods": "deviceCodeFlow"})


# --- identity depth, task 2: conditional access returns a page -----------------

async def _ca_limited(policies, **kw):
    with respx.mock as router:
        _token(router)
        router.get(CA).mock(return_value=httpx.Response(200, json={"value": policies}))
        async with GraphClient(CFG) as gc:
            return await list_conditional_access_policies(gc, **kw)


@pytest.mark.asyncio
async def test_conditional_access_returns_a_bounded_page_and_a_note():
    from f0_sectools_core.paging import is_row

    findings = await _ca_limited([_policy(name=f"P{i}") for i in range(30)])
    assert _ev(findings[0])["part"] == "summary"
    assert len([f for f in findings if is_row(f)]) == 25
    note = findings[-1]
    assert _ev(note)["part"] == "note"
    assert _ev(note)["shown"] == "25" and _ev(note)["total"] == "30"


@pytest.mark.asyncio
async def test_conditional_access_summary_counts_every_policy():
    policies = [_policy(name=f"P{i}") for i in range(28)]
    policies += [_policy(name="Off1", state="disabled"), _policy(name="Off2", state="disabled")]
    findings = await _ca_limited(policies, limit=5)
    head = _ev(findings[0])
    assert head["policies_total"] == "30" and head["disabled"] == "2"  # both beyond the page
    assert len(findings) == 1 + 5 + 1


@pytest.mark.asyncio
async def test_conditional_access_under_the_limit_has_no_note():
    findings = await _ca_limited([_policy(name=f"P{i}") for i in range(3)])
    assert len(findings) == 4 and all(_ev(f).get("part") != "note" for f in findings)


@pytest.mark.asyncio
async def test_server_conditional_access_takes_a_limit():
    from f0_entra_mcp import server

    tools = {t.name: t for t in await server.mcp.list_tools()}
    props = tools["list_conditional_access_policies"].input_schema["properties"]
    assert props["limit"]["type"] == "integer" and props["limit"]["default"] == 25


# --- identity depth, task 3: get_mfa_registration ------------------------------

MFA = GRAPH + "/reports/authenticationMethods/userRegistrationDetails"
MFA_METHODS = r".*/reports/authenticationMethods/usersRegisteredByMethod.*"
ADMINS_NOT = "isAdmin eq true and isMfaCapable eq false"
MEMBERS_NOT = "userType eq 'member' and isMfaCapable eq false"
OTHERS_NOT = "userType eq 'member' and isMfaCapable eq false and isAdmin eq false"
MFA_COUNTS = {
    "userType eq 'member'": 120,
    "userType eq 'member' and isMfaCapable eq true": 90,
    MEMBERS_NOT: 30,
    "userType eq 'member' and isMfaRegistered eq true": 95,
    "isAdmin eq true": 8,
    ADMINS_NOT: 2,
    "userType eq 'guest'": 400,
    "userType eq 'guest' and isMfaCapable eq false": 390,
}
MFA_METHOD_MIX = [
    {"authenticationMethod": "microsoftAuthenticatorPush", "userCount": 80},
    {"authenticationMethod": "mobilePhone", "userCount": 12},
    {"authenticationMethod": "fido2SecurityKey", "userCount": 0},
]


def _mfa_user(name, admin=False, capable=False, registered=False, methods=(),
              user_type="member"):
    return {"id": f"id-{name}", "userPrincipalName": f"{name}@corp.example",
            "userType": user_type, "isAdmin": admin, "isMfaCapable": capable,
            "isMfaRegistered": registered, "methodsRegistered": list(methods),
            "lastUpdatedDateTime": "2026-12-01T00:00:00Z"}


def _mfa_router(router, counts=None, rows=None, no_count=(), methods_status=200,
                details_status=200, rows_status=200, method_mix=None):
    """Mock both MFA reports. `rows` maps a row filter to the accounts it returns."""
    counts = MFA_COUNTS if counts is None else counts
    rows = rows or {}

    def details(request):
        p = dict(request.url.params)
        flt = p.get("$filter", "")
        if details_status != 200:
            return httpx.Response(details_status, json={"error": {"message": "x"}},
                                  headers={"Retry-After": "0"})
        if p.get("$count") == "true":
            if flt in no_count:
                return httpx.Response(200, json={"value": [_mfa_user("someone")]})
            return httpx.Response(200, json={"@odata.count": counts[flt], "value": []})
        if rows_status != 200:
            return httpx.Response(rows_status, json={"error": {"message": "x"}},
                                  headers={"Retry-After": "0"})
        return httpx.Response(200, json={"value": rows.get(flt, [])[: int(p["$top"])]})

    router.get(MFA).mock(side_effect=details)
    router.get(url__regex=MFA_METHODS).mock(return_value=httpx.Response(
        methods_status,
        json={"userRegistrationMethodCounts": method_mix or MFA_METHOD_MIX}
        if methods_status == 200
        else {"error": {"message": "x"}},
        headers={"Retry-After": "0"},
    ))


async def _mfa(scope="admins", limit=25, **kw):
    from f0_entra_mcp.tools import get_mfa_registration

    with respx.mock as router:
        _token(router)
        _mfa_router(router, **kw)
        async with GraphClient(CFG) as gc:
            findings = await get_mfa_registration(gc, scope, limit)
        return findings, _requested(router)


@pytest.mark.asyncio
async def test_mfa_summary_counts_come_from_odata_count():
    findings, calls = await _mfa()
    head = findings[0]
    ev = _ev(head)
    assert ev["part"] == "summary"
    assert head.title == (
        "MFA coverage: 90 of 120 members can use MFA; 2 of 8 administrators cannot"
    )
    assert [e.key for e in head.evidence] == [
        "part", "members_total", "members_mfa_capable", "members_not_mfa_capable",
        "members_mfa_registered", "admins_total", "admins_not_mfa_capable",
        "guests_total", "guests_not_mfa_capable",
        "method_1", "method_2", "method_counts_source", "not_counted",
    ]
    assert ev["members_not_mfa_capable"] == "30" and ev["members_mfa_registered"] == "95"
    assert ev["guests_total"] == "400" and ev["guests_not_mfa_capable"] == "390"
    assert ev["method_1"] == "microsoftAuthenticatorPush: 80"
    assert ev["method_2"] == "mobilePhone: 12"
    assert ev["method_counts_source"] == "separate report; its totals can differ"
    assert ev["not_counted"] == "disabled accounts"
    counting = [p for path, p in calls if p.get("$count") == "true"]
    assert len(counting) == 8 and all(p["$top"] == "1" for p in counting)


@pytest.mark.asyncio
async def test_mfa_missing_count_reads_not_read():
    # The page comes back with a row and no count: one row is not "1 member".
    findings, _ = await _mfa(no_count=("userType eq 'member'",))
    ev = _ev(findings[0])
    assert ev["members_total"] == "not read"
    assert ev["members_mfa_capable"] == "90"
    assert findings[0].title == (
        "MFA coverage: member counts not read; 2 of 8 administrators cannot"
    )


@pytest.mark.asyncio
async def test_mfa_admin_rows_are_high_and_members_medium():
    findings, _ = await _mfa("all", rows={
        ADMINS_NOT: [_mfa_user("root", admin=True, registered=True, methods=["email"])],
        OTHERS_NOT: [_mfa_user("zed")],
    })
    admin, member = findings[1], findings[2]
    assert admin.title == "Administrator cannot use MFA: root@corp.example"
    assert admin.severity.value == "high" and admin.finding_type.value == "misconfig"
    assert admin.entity.kind.value == "user" and admin.entity.id == "id-root"
    assert admin.entity.name == "root@corp.example"
    assert _ev(admin) == {"is_admin": "true", "mfa_registered": "true", "methods": "email",
                          "user_type": "member", "last_updated": "2026-12-01T00:00:00Z"}
    assert member.title == "Cannot use MFA: zed@corp.example"
    assert member.severity.value == "medium"
    assert _ev(member)["methods"] == "none" and _ev(member)["is_admin"] == "false"


@pytest.mark.asyncio
async def test_mfa_scope_all_lists_admins_first_and_no_guests():
    findings, calls = await _mfa("all", limit=4, rows={
        ADMINS_NOT: [_mfa_user("root", admin=True)],
        # a guest and a repeat of the administrator: a filter that was not honoured
        OTHERS_NOT: [_mfa_user("visitor", user_type="guest"),
                     _mfa_user("root", admin=True), _mfa_user("zed")],
    })
    from f0_sectools_core.paging import is_row

    assert [f.entity.name for f in findings if is_row(f)] == [
        "root@corp.example", "zed@corp.example"]
    listing = [p for _, p in calls if p.get("$count") != "true" and "$filter" in p]
    assert [p["$filter"] for p in listing] == [ADMINS_NOT, OTHERS_NOT]
    assert [p["$top"] for p in listing] == ["4", "3"]  # the second read fills the page
    assert all(p["$orderby"] == "userPrincipalName" for p in listing)


@pytest.mark.asyncio
async def test_mfa_row_failing_the_recheck_is_dropped():
    findings, _ = await _mfa(rows={ADMINS_NOT: [
        _mfa_user("capable", admin=True, capable=True), _mfa_user("root", admin=True)]})
    from f0_sectools_core.paging import is_row

    assert [f.entity.name for f in findings if is_row(f)] == ["root@corp.example"]


@pytest.mark.asyncio
async def test_mfa_note_total_is_the_platform_count():
    counts = {**MFA_COUNTS, ADMINS_NOT: 40}
    findings, _ = await _mfa(counts=counts, limit=25, rows={
        ADMINS_NOT: [_mfa_user(f"a{i:02d}", admin=True) for i in range(40)]})
    note = _ev(findings[-1])
    assert note["part"] == "note" and note["shown"] == "25" and note["total"] == "40"
    assert "hostname" not in findings[-1].recommended_action.summary
    # scope "all" measures against every member who cannot
    counts = {**MFA_COUNTS, MEMBERS_NOT: 30}
    findings, _ = await _mfa("all", counts=counts, limit=5, rows={
        OTHERS_NOT: [_mfa_user(f"m{i:02d}") for i in range(30)]})
    assert _ev(findings[-1])["shown"] == "5" and _ev(findings[-1])["total"] == "30"


@pytest.mark.asyncio
async def test_mfa_no_note_when_everything_is_shown():
    findings, _ = await _mfa(rows={
        ADMINS_NOT: [_mfa_user("root", admin=True), _mfa_user("su", admin=True)]})
    assert len(findings) == 3 and all(_ev(f).get("part") != "note" for f in findings)


@pytest.mark.asyncio
async def test_mfa_method_report_failure_leaves_counts_intact():
    findings, _ = await _mfa(methods_status=500)
    ev = _ev(findings[0])
    assert ev["members_total"] == "120" and ev["admins_not_mfa_capable"] == "2"
    assert ev["method_counts_source"] == "not read"
    assert not [k for k in ev if k.startswith("method_") and k != "method_counts_source"]


@pytest.mark.asyncio
async def test_mfa_row_read_failure_keeps_the_summary():
    findings, _ = await _mfa(rows_status=500)
    assert len(findings) == 1
    ev = _ev(findings[0])
    assert ev["members_total"] == "120" and ev["accounts_listed"] == "not read"


@pytest.mark.asyncio
async def test_mfa_permission_missing_names_the_permission():
    findings, calls = await _mfa(details_status=403)
    assert len(findings) == 1 and "AuditLog.Read.All" in findings[0].title
    assert len(calls) == 1  # nothing else is asked once the report is refused


@pytest.mark.asyncio
async def test_mfa_invalid_scope_falls_back_to_admins():
    findings, calls = await _mfa("everyone", rows={
        ADMINS_NOT: [_mfa_user("root", admin=True)], OTHERS_NOT: [_mfa_user("zed")]})
    listing = [p["$filter"] for _, p in calls if p.get("$count") != "true" and "$filter" in p]
    assert listing == [ADMINS_NOT]
    from f0_sectools_core.paging import is_row

    assert [f.entity.name for f in findings if is_row(f)] == ["root@corp.example"]


@pytest.mark.asyncio
async def test_server_registers_get_mfa_registration():
    from f0_entra_mcp import server

    tools = {t.name: t for t in await server.mcp.list_tools()}
    props = tools["get_mfa_registration"].input_schema["properties"]
    assert props["scope"]["enum"] == ["admins", "all"] and props["scope"]["default"] == "admins"
    assert props["limit"]["default"] == 25
    assert set(props) == {"scope", "limit"}


# --- identity depth, task 4: list_directory_changes ----------------------------

AUDITS = GRAPH + "/auditLogs/directoryAudits"
BOB_ID = "22222222-3333-4444-5555-666666666666"
DIRECTORY = {"ada@corp.example": UID, "bob@corp.example": BOB_ID}


def _target(name="Bob Stone", upn="bob@corp.example", kind="User", oid=BOB_ID, props=()):
    return {"displayName": name, "userPrincipalName": upn, "type": kind, "id": oid,
            "modifiedProperties": [
                {"displayName": n, "oldValue": old, "newValue": new} for n, old, new in props]}


def _change(op="Update user", category="UserManagement", when="2026-12-18T10:00:00Z",
            actor="ada@corp.example", actor_id=UID, app=None, result="success",
            targets=None, service="Core Directory", reason="", address=None, by=None):
    by = by or ({"user": None, "app": {"displayName": app}} if app else
                {"user": {"userPrincipalName": actor, "id": actor_id,
                          "displayName": "A User", "ipAddress": address}, "app": None})
    return {"id": f"{op}-{when}", "activityDateTime": when, "activityDisplayName": op,
            "category": category, "result": result, "resultReason": reason,
            "loggedByService": service, "initiatedBy": by,
            "targetResources": [_target()] if targets is None else targets}


def _users_lookup(router, status=200):
    """/users by sign-in name (a $filter, any case) and by object id (a path)."""
    def by_name(request):
        if status != 200:
            return httpx.Response(status, json={"error": {"message": "x"}},
                                  headers={"Retry-After": "0"})
        flt = dict(request.url.params).get("$filter", "")
        name = flt.removeprefix("userPrincipalName eq '").removesuffix("'").lower()
        hit = [{"id": DIRECTORY[name], "userPrincipalName": name}] if name in DIRECTORY else []
        return httpx.Response(200, json={"value": hit})

    router.get(USERS).mock(side_effect=by_name)
    for name, oid in DIRECTORY.items():
        router.get(f"{USERS}/{oid}").mock(return_value=httpx.Response(
            200, json={"id": oid, "userPrincipalName": name}))
    # Any other object id is not a user: a group, a service principal, a deleted account.
    router.get(url__regex=rf"{re.escape(USERS)}/[0-9a-f-]{{36}}(\?.*)?$").mock(
        return_value=httpx.Response(
            status if status != 200 else 404, json={"error": {"message": "x"}},
            headers={"Retry-After": "0"}))


def _exact_names(flt: str, records: list) -> list:
    """The platform's name filters as the live check found them: exact spelling, case
    included. The time and category clauses are not applied (the records are the window)."""
    def keep(r):
        app = (r["initiatedBy"].get("app") or {}).get("displayName")
        for want in re.findall(r"initiatedBy/app/displayName eq '([^']*)'", flt):
            if app != want:
                return False
        for field, want in re.findall(r"t/(displayName|userPrincipalName) eq '([^']*)'", flt):
            if not any(t.get(field) == want for t in r["targetResources"]):
                return False
        return True

    return [r for r in records if keep(r)]


ROLE_GROUP_ID = "55555555-6666-7777-8888-999999999999"


async def _changes(records=(), more=False, status=200, users_status=200, platform=None,
                   groups_status=200, **kw):
    from f0_entra_mcp.tools import list_directory_changes

    with respx.mock as router:
        _token(router)
        body: dict = {"value": list(records)}
        if more:
            body["@odata.nextLink"] = AUDITS + "?$skiptoken=x"

        def audits(request):
            if status != 200:
                return httpx.Response(status, json={"error": {"message": "x"}},
                                      headers={"Retry-After": "0"})
            if platform:
                flt = dict(request.url.params).get("$filter", "")
                return httpx.Response(200, json={"value": platform(flt, list(records))})
            return httpx.Response(200, json=body)

        router.get(AUDITS).mock(side_effect=audits)
        # Groups that can hold a directory role, read to weigh "Add member to group".
        router.get(GRAPH + "/groups").mock(return_value=httpx.Response(
            groups_status,
            json={"value": [{"id": ROLE_GROUP_ID}]} if groups_status == 200
            else {"error": {"message": "x"}},
            headers={"Retry-After": "0"}))
        _users_lookup(router, users_status)
        async with GraphClient(CFG) as gc:
            findings = await list_directory_changes(gc, **kw)
        return findings, _requested(router)


def _audit_filter(calls) -> str:
    return next(p["$filter"] for path, p in calls if path.endswith("/directoryAudits"))


def _rows(findings):
    from f0_sectools_core.paging import is_row

    return [f for f in findings if is_row(f)]


@pytest.mark.parametrize("category,clause", [
    ("all", ""),
    ("roles", " and (category eq 'RoleManagement' or category eq 'ResourceManagement')"),
    ("applications", " and category eq 'ApplicationManagement'"),
    ("users", " and category eq 'UserManagement'"),
    ("groups", " and category eq 'GroupManagement'"),
    ("policy", " and category eq 'Policy'"),
])
@pytest.mark.asyncio
async def test_changes_category_filter_strings_are_exact(category, clause):
    import re

    _, calls = await _changes(category=category)
    flt = _audit_filter(calls)
    assert re.fullmatch(
        r"activityDateTime ge \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ" + re.escape(clause), flt)
    params = next(p for path, p in calls if path.endswith("/directoryAudits"))
    assert params["$top"] == "1000"


@pytest.mark.asyncio
async def test_changes_roles_keeps_pim_resource_management_only():
    findings, _ = await _changes(category="roles", records=[
        _change("Add member to role", "RoleManagement"),
        _change("Add member to role completed (PIM activation)", "ResourceManagement",
                service="PIM", when="2026-12-18T09:00:00Z"),
        _change("Update resource", "ResourceManagement", service="Azure RBAC"),
        _change("Update user", "UserManagement"),  # a filter the platform did not honour
    ])
    assert [_ev(f)["operation"] for f in _rows(findings)] == [
        "Add member to role", "Add member to role completed (PIM activation)"]
    assert _ev(findings[0])["changes_read"] == "2"


@pytest.mark.asyncio
async def test_changes_user_actor_is_matched_by_the_tool_when_the_platform_ignores_it():
    findings, calls = await _changes(actor="ada@corp.example", records=[
        _change("Update user", when="2026-12-18T10:00:00Z"),
        _change("Reset user password", actor="bob@corp.example", actor_id=BOB_ID),
        _change("Update application", "ApplicationManagement", app="Provisioning Service"),
    ])
    rows = _rows(findings)
    assert [_ev(f)["actor"] for f in rows] == ["ada@corp.example"]
    assert "initiatedBy" not in _audit_filter(calls)  # the platform's filter is not trusted
    head = _ev(findings[0])
    assert head["actor_match"] == "scanned records only" and head["changes_read"] == "1"
    assert head["sensitive_total"] == "0"  # the other user's password reset is not counted


@pytest.mark.asyncio
async def test_changes_user_actor_matches_ignoring_case():
    findings, _ = await _changes(actor="ADA@CORP.EXAMPLE", records=[
        _change("Update user", actor="Ada@Corp.Example", actor_id="other-id"),
        _change("Update group", "GroupManagement", actor="renamed@corp.example",
                actor_id=UID, when="2026-12-18T09:00:00Z"),  # same object id, new name
        _change("Update user", actor="bob@corp.example", actor_id=BOB_ID),
    ])
    assert [_ev(f)["actor"] for f in _rows(findings)] == [
        "Ada@Corp.Example", "renamed@corp.example"]


@pytest.mark.asyncio
async def test_changes_app_actor_is_filtered_by_the_platform():
    findings, calls = await _changes(actor="  Provisioning Service ", records=[
        _change("Update application", "ApplicationManagement", app="provisioning service"),
        _change("Update application", "ApplicationManagement", app="Another App"),
        _change("Update user"),
    ])
    assert _audit_filter(calls).endswith(
        " and initiatedBy/app/displayName eq 'Provisioning Service'")
    assert [_ev(f)["actor"] for f in _rows(findings)] == ["provisioning service"]
    assert not [path for path, _ in calls if "/users" in path]
    assert _ev(findings[0])["actor_match"] == "application name"


@pytest.mark.asyncio
async def test_changes_target_user_is_resolved_then_filtered():
    findings, calls = await _changes(target="BOB@corp.example", records=[
        _change("Reset user password"),
        _change("Update user", targets=[_target("Ada", "ada@corp.example", oid=UID)]),
    ])
    assert _audit_filter(calls).endswith(
        " and targetResources/any(t: t/userPrincipalName eq 'bob@corp.example')")
    assert [_ev(f)["target"] for f in _rows(findings)] == ["bob@corp.example"]


@pytest.mark.asyncio
async def test_changes_target_matches_any_target_of_a_record():
    findings, _ = await _changes(target="Helpdesk Admins", records=[
        _change("Add member to group", "GroupManagement", targets=[
            _target(), _target("helpdesk admins", None, "Group", "g-1")]),
        _change("Add member to group", "GroupManagement", targets=[
            _target(), _target("Other Group", None, "Group", "g-2")]),
    ])
    assert len(_rows(findings)) == 1


@pytest.mark.asyncio
async def test_changes_unknown_actor_is_scanned_and_reads_as_nothing_found_with_a_hint():
    # Not "No Entra user": a deleted account is unknown to /users and still in the log.
    findings, calls = await _changes(actor="ghost@corp.example", records=[_change()])
    head = findings[0]
    assert len(findings) == 1
    assert head.title == "No directory changes found for this filter in the last 24 hours"
    assert _ev(head)["actor_lookup"] == "not found"
    assert "check the spelling" in head.recommended_action.summary
    assert [path for path, _ in calls if path.endswith("/directoryAudits")]


@pytest.mark.parametrize("status,word", [(403, "not permitted"), (500, "failed")])
@pytest.mark.asyncio
async def test_changes_lookup_failure_goes_on_with_the_typed_value(status, word):
    findings, _ = await _changes(actor="Ada@corp.example", users_status=status, records=[
        _change("Update user"), _change("Update user", actor="bob@corp.example",
                                        actor_id=BOB_ID)])
    assert [_ev(f)["actor"] for f in _rows(findings)] == ["ada@corp.example"]
    assert _ev(findings[0])["actor_lookup"] == word


@pytest.mark.asyncio
async def test_changes_sensitive_operations_sort_first_across_the_scan():
    routine = [_change("Update user", when=f"2026-12-18T10:{i:02d}:00Z") for i in range(30)]
    old = _change("Add member to role", "RoleManagement", when="2026-12-17T01:00:00Z")
    findings, _ = await _changes(records=[*reversed(routine), old], limit=5)
    rows = _rows(findings)
    assert len(rows) == 5
    assert _ev(rows[0])["operation"] == "Add member to role"
    assert rows[0].severity.value == "medium" and rows[1].severity.value == "info"
    assert rows[0].finding_type.value == "hunt_result"
    assert [_ev(f)["time"] for f in rows[1:]] == [
        f"2026-12-18T10:{i:02d}:00Z" for i in (29, 28, 27, 26)]
    note = _ev(findings[-1])
    assert note["part"] == "note" and note["shown"] == "5" and note["total"] == "31"
    assert "hostname" not in findings[-1].recommended_action.summary


@pytest.mark.asyncio
async def test_changes_sensitive_match_survives_en_dash_and_trailing_space():
    findings, _ = await _changes(records=[_change(
        "Update application \u2013 Certificates and secrets management ",
        "ApplicationManagement",
        targets=[_target("Payroll App", None, "Application", "app-1")])])
    row = _rows(findings)[0]
    assert row.severity.value == "medium"
    head = _ev(findings[0])
    assert head["sensitive_total"] == "1"
    assert head["sensitive_1"] == (
        "Update application \u2013 Certificates and secrets management: 1")
    assert row.entity.kind.value == "app" and row.entity.name == "Payroll App"


@pytest.mark.asyncio
async def test_changes_scan_at_the_cap_reads_at_least():
    records = [_change(when=f"2026-12-18T{i // 60:02d}:{i % 60:02d}:00Z") for i in range(1000)]
    findings, _ = await _changes(records=records, more=True)
    head = findings[0]
    assert _ev(head)["changes_read"] == "at least 1000" and _ev(head)["scan_complete"] == "no"
    assert head.title == (
        "Directory changes: at least 1000 in the last 24 hours, at least 0 sensitive")
    assert _ev(head)["failed"] == "at least 0" and _ev(head)["distinct_actors"] == "at least 1"
    assert _ev(head)["sensitive_total"] == "at least 0"
    assert _ev(head)["category_1"] == "UserManagement: at least 1000"
    note = findings[-1]
    assert _ev(note)["part"] == "note" and "total" not in _ev(note)
    assert "at least 1000" in note.recommended_action.summary


@pytest.mark.asyncio
async def test_changes_nothing_kept_from_a_cut_scan_does_not_say_none():
    records = [_change(actor="bob@corp.example", actor_id=BOB_ID) for _ in range(1000)]
    findings, _ = await _changes(records=records, more=True, actor="ada@corp.example")
    assert len(findings) == 1
    assert findings[0].title == (
        "No matching directory changes in the newest 1000 records of the last 24 hours")
    assert _ev(findings[0])["scan_complete"] == "no"


@pytest.mark.asyncio
async def test_changes_none_found_is_the_summary_alone():
    findings, _ = await _changes(hours_back=48)
    assert len(findings) == 1 and _ev(findings[0])["part"] == "summary"
    assert findings[0].title == (
        "No directory changes found for this filter in the last 48 hours")
    assert _ev(findings[0])["changes_read"] == "0" and _ev(findings[0])["scan_complete"] == "yes"


@pytest.mark.asyncio
async def test_changes_summary_counts_and_row_fields():
    findings, _ = await _changes(records=[
        _change("Add member to role", "RoleManagement", when="2026-12-18T12:00:00Z",
                address="203.0.113.7", result="failure", reason="Not authorized"),
        _change("Add member to role", "RoleManagement", when="2026-12-18T11:00:00Z",
                actor="bob@corp.example", actor_id=BOB_ID),
        _change("Update user", when="2026-12-18T10:00:00Z", targets=[]),
    ])
    head = findings[0]
    assert head.title == "Directory changes: 3 in the last 24 hours, 2 sensitive"
    assert [(e.key, e.value) for e in head.evidence] == [
        ("part", "summary"), ("changes_read", "3"), ("scan_complete", "yes"),
        ("window_hours", "24"), ("failed", "1"), ("distinct_actors", "2"),
        ("sensitive_total", "2"), ("sensitive_1", "Add member to role: 2"),
        ("category_1", "RoleManagement: 2"), ("category_2", "UserManagement: 1"),
    ]
    first, last = _rows(findings)[0], _rows(findings)[-1]
    assert first.title == "Add member to role by ada@corp.example"
    assert _ev(first) == {
        "time": "2026-12-18T12:00:00Z", "operation": "Add member to role",
        "category": "RoleManagement", "result": "failure", "result_reason": "Not authorized",
        "actor": "ada@corp.example", "actor_address": "203.0.113.7",
        "target": "bob@corp.example", "target_type": "User"}
    assert first.entity.kind.value == "user" and first.entity.id == BOB_ID
    assert last.entity is None and _ev(last)["target"] == "none"
    assert "result_reason" not in _ev(last) and "actor_address" not in _ev(last)


@pytest.mark.asyncio
async def test_changes_modified_properties_are_cut_and_counted():
    props = [("AccountEnabled", "[true]", "[false]"), ("Notes", "a" * 500, "b" * 500),
             ("City", "", "Lisbon"), ("Title", "x", "y"), ("Dept", "x", "y")]
    findings, _ = await _changes(records=[_change(targets=[_target(props=props)])])
    ev = _ev(_rows(findings)[0])
    assert ev["changed_1"] == "AccountEnabled: [true] -> [false]"
    assert ev["changed_2"] == f"Notes: {'a' * 200} -> {'b' * 200}"
    assert ev["changed_3"] == "City:  -> Lisbon"
    assert ev["changes_omitted"] == "2" and "changed_4" not in ev


@pytest.mark.asyncio
@pytest.mark.parametrize("op", [
    "Reset user password", "Change user password", "Reset password (self-service)",
    "Update device local administrator password",
])
async def test_changes_a_password_operation_shows_no_old_or_new_value(op):
    props = [("AnyProperty", "old-value-9c1", "new-value-7f2")]
    findings, _ = await _changes(records=[_change(op=op, targets=[_target(props=props)])])
    row = _rows(findings)[0]
    assert _ev(row)["changed_1"] == "AnyProperty: values withheld"
    assert "old-value-9c1" not in row.model_dump_json()
    assert "new-value-7f2" not in row.model_dump_json()


@pytest.mark.asyncio
async def test_changes_a_property_named_like_a_secret_shows_no_value_and_its_neighbour_does():
    props = [("PasswordProfile", "old-value-9c1", "new-value-7f2"),
             ("ClientSecret", "", "new-value-3aa"), ("DisplayName", "Old app", "New app")]
    findings, _ = await _changes(records=[_change(
        op="Update application", category="ApplicationManagement",
        targets=[_target(name="Payroll app", upn=None, kind="Application", props=props)])])
    row = _rows(findings)[0]
    ev = _ev(row)
    assert ev["changed_1"] == "PasswordProfile: values withheld"
    assert ev["changed_2"] == "ClientSecret: values withheld"
    assert ev["changed_3"] == "DisplayName: Old app -> New app"
    for leaked in ("old-value-9c1", "new-value-7f2", "new-value-3aa"):
        assert leaked not in row.model_dump_json()


@pytest.mark.asyncio
async def test_changes_a_new_application_credential_still_shows_which_key_was_added():
    # The key's id, type and name are what an investigator needs, and none is a secret.
    props = [("KeyDescription", "[]", "[KeyIdentifier=k-1,KeyType=Password,DisplayName=ci]")]
    findings, _ = await _changes(records=[_change(
        op="Add service principal credentials", category="ApplicationManagement",
        targets=[_target(name="Payroll app", upn=None, kind="ServicePrincipal", props=props)])])
    assert _ev(_rows(findings)[0])["changed_1"] == (
        "KeyDescription: [] -> [KeyIdentifier=k-1,KeyType=Password,DisplayName=ci]")


@pytest.mark.asyncio
async def test_changes_quote_in_a_target_is_doubled():
    _, calls = await _changes(target="O'Brien Group")
    assert _audit_filter(calls).endswith(
        " and targetResources/any(t: t/displayName eq 'O''Brien Group')")


@pytest.mark.asyncio
async def test_changes_long_filter_value_is_cut_to_120():
    _, calls = await _changes(target="g" * 300)
    assert _audit_filter(calls).endswith(f"t/displayName eq '{'g' * 120}')")


@pytest.mark.parametrize("given,shown,hours", [
    (100000, "720", 720), (0, "1", 1), (-5, "1", 1), ("abc", "24", 24), (6.5, "6.5", 6.5)])
@pytest.mark.asyncio
async def test_changes_window_is_clamped(given, shown, hours):
    from datetime import UTC, datetime, timedelta

    findings, calls = await _changes(hours_back=given)
    assert _ev(findings[0])["window_hours"] == shown
    start = datetime.strptime(
        _audit_filter(calls).removeprefix("activityDateTime ge "), "%Y-%m-%dT%H:%M:%SZ"
    ).replace(tzinfo=UTC)
    assert abs((datetime.now(UTC) - timedelta(hours=hours)) - start) < timedelta(minutes=2)


@pytest.mark.asyncio
async def test_changes_permission_missing():
    findings, _ = await _changes(status=403)
    assert len(findings) == 1 and "AuditLog.Read.All" in findings[0].title


@pytest.mark.asyncio
async def test_server_registers_list_directory_changes():
    from f0_entra_mcp import server

    tools = {t.name: t for t in await server.mcp.list_tools()}
    props = tools["list_directory_changes"].input_schema["properties"]
    assert props["category"]["enum"] == [
        "all", "roles", "applications", "users", "groups", "policy"]
    assert props["category"]["default"] == "all"
    assert props["actor"]["default"] == "" and props["target"]["default"] == ""
    assert props["hours_back"]["default"] == 24 and props["limit"]["default"] == 25
    assert set(props) == {"category", "actor", "target", "hours_back", "limit"}


# --- identity depth, task 5: list_sign_ins --------------------------------------

SIGNINS = "https://graph.microsoft.com/beta/auditLogs/signIns"
INTERACTIVE = "signInEventTypes/any(t: t eq 'interactiveUser')"


def _sign_in(when="2026-12-18T10:00:00Z", upn="ada@corp.example", uid=UID,
             address="203.0.113.7", code=0, reason="", country="PT", city="Lisbon",
             client="Browser", risk="none", auth="multiFactorAuthentication",
             types=("interactiveUser",), **extra):
    return {"createdDateTime": when, "userPrincipalName": upn, "userId": uid,
            "appDisplayName": "Office Portal", "resourceDisplayName": "Graph API",
            "ipAddress": address, "location": {"city": city, "countryOrRegion": country},
            "status": {"errorCode": code, "failureReason": reason},
            "clientAppUsed": client, "conditionalAccessStatus": "success",
            "deviceDetail": {"isCompliant": True, "isManaged": False},
            "riskLevelDuringSignIn": risk, "authenticationRequirement": auth,
            "signInEventTypes": list(types), **extra}


async def _sign_ins(records=(), more=False, status=200, users_status=200, **kw):
    from f0_entra_mcp.tools import list_sign_ins

    with respx.mock as router:
        _token(router)
        body: dict = {"value": list(records)}
        if more:
            body["@odata.nextLink"] = SIGNINS + "?$skiptoken=x"
        router.get(SIGNINS).mock(return_value=httpx.Response(
            status, json=body if status == 200 else {"error": {"message": "x"}},
            headers={"Retry-After": "0"}))
        _users_lookup(router, users_status)
        async with GraphClient(CFG) as gc:
            findings = await list_sign_ins(gc, **kw)
        return findings, _requested(router)


def _log_calls(calls):
    return [p for path, p in calls if path.endswith("/auditLogs/signIns")]


@pytest.mark.asyncio
async def test_sign_ins_name_is_resolved_and_the_log_filtered_on_user_id():
    import re

    findings, calls = await _sign_ins([_sign_in()], user=" ada@corp.example ")
    flt = _log_calls(calls)[0]["$filter"]
    assert re.fullmatch(
        r"createdDateTime ge \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ and "
        + re.escape(f"{INTERACTIVE} and userId eq '{UID}'"), flt)
    assert "userPrincipalName" not in flt  # the log is never filtered on a name
    assert [path for path, _ in calls][-1] == "/beta/auditLogs/signIns"
    assert _log_calls(calls)[0]["$top"] == "1000"
    assert len(_rows(findings)) == 1


@pytest.mark.asyncio
async def test_sign_ins_upper_case_name_finds_the_account():
    findings, calls = await _sign_ins([_sign_in()], user="ADA@CORP.EXAMPLE")
    assert f"userId eq '{UID}'" in _log_calls(calls)[0]["$filter"]
    assert _rows(findings)[0].entity.name == "ada@corp.example"


@pytest.mark.asyncio
async def test_sign_ins_object_id_needs_no_lookup():
    findings, calls = await _sign_ins([_sign_in(uid=HEXID)], user=HEXID.upper())
    assert HEXID != HEXID.upper()
    assert [path for path, _ in calls] == ["/beta/auditLogs/signIns"]
    # object ids are stored in lower case, and the log's string filters match case
    assert f"userId eq '{HEXID}'" in _log_calls(calls)[0]["$filter"]
    assert len(_rows(findings)) == 1


@pytest.mark.parametrize("bad", ["ada", "CORP\\ada", "ada lovelace@corp.example"])
@pytest.mark.asyncio
async def test_sign_ins_account_name_makes_no_graph_call(bad):
    findings, calls = await _sign_ins([_sign_in()], user=bad)
    assert len(findings) == 1 and calls == []
    assert findings[0].title == (
        f"Cannot look up '{bad}': give a sign-in name (name@domain) or an object id")


@pytest.mark.asyncio
async def test_sign_ins_unknown_user_is_one_finding():
    findings, calls = await _sign_ins([_sign_in()], user="ghost@corp.example")
    assert len(findings) == 1 and findings[0].title == "No Entra user ghost@corp.example"
    assert _log_calls(calls) == []


@pytest.mark.parametrize("status,word", [(403, "not permitted"), (500, "failed")])
@pytest.mark.asyncio
async def test_sign_ins_denied_lookup_does_not_read_the_log(status, word):
    findings, calls = await _sign_ins(
        [_sign_in()], user="ada@corp.example", users_status=status)
    assert len(findings) == 1 and _log_calls(calls) == []
    assert findings[0].title == (
        "Could not resolve ada@corp.example to an account, so its sign-ins were not read")
    assert _ev(findings[0])["user_lookup"] == word


@pytest.mark.parametrize("bad", ["10.0.0.999", "example.com", "203.0.113.7' or 1 eq 1"])
@pytest.mark.asyncio
async def test_sign_ins_bad_ip_makes_no_graph_call(bad):
    findings, calls = await _sign_ins([_sign_in()], ip_address=bad)
    assert len(findings) == 1 and calls == []
    assert findings[0].title == f"Cannot look up '{bad}': not an IP address"


@pytest.mark.asyncio
async def test_sign_ins_address_is_a_quoted_literal_and_ipv6_is_normalised():
    _, calls = await _sign_ins(ip_address=" 203.0.113.7 ")
    assert _log_calls(calls)[0]["$filter"].endswith(" and ipAddress eq '203.0.113.7'")
    findings, calls = await _sign_ins(
        [_sign_in(address="2001:db8::1")], ip_address="2001:0DB8:0000:0000:0000:0000:0000:0001")
    assert _log_calls(calls)[0]["$filter"].endswith(" and ipAddress eq '2001:db8::1'")
    assert len(_rows(findings)) == 1


@pytest.mark.parametrize("kind,clause", [
    ("interactive", INTERACTIVE),
    ("non_interactive", "signInEventTypes/any(t: t eq 'nonInteractiveUser')"),
    ("service", INTERACTIVE),  # not a kind: the default
])
@pytest.mark.asyncio
async def test_sign_ins_kind_clause_is_always_sent(kind, clause):
    _, calls = await _sign_ins(kind=kind)
    assert f" and {clause}" in _log_calls(calls)[0]["$filter"]


@pytest.mark.parametrize("outcome,clause", [
    ("failed", " and status/errorCode ne 0"), ("succeeded", " and status/errorCode eq 0"),
    ("all", None), ("blocked", None)])
@pytest.mark.asyncio
async def test_sign_ins_outcome_clauses(outcome, clause):
    _, calls = await _sign_ins(outcome=outcome)
    flt = _log_calls(calls)[0]["$filter"]
    assert flt.endswith(clause) if clause else "errorCode" not in flt


@pytest.mark.asyncio
async def test_sign_ins_row_failing_a_recheck_is_dropped():
    findings, _ = await _sign_ins(
        [
            _sign_in(when="2026-12-18T10:00:00Z", code=50126, reason="Bad password"),
            _sign_in(upn="bob@corp.example", uid=BOB_ID, code=50126),  # another account
            _sign_in(address="198.51.100.9", code=50126),  # another address
            _sign_in(types=("nonInteractiveUser",), code=50126),  # the other kind
            _sign_in(code=0),  # succeeded, and only failures were asked for
        ],
        user="ada@corp.example", ip_address="203.0.113.7", outcome="failed",
    )
    assert len(_rows(findings)) == 1
    head = _ev(findings[0])
    assert head["sign_ins_read"] == "1" and head["failed"] == "1"
    assert head["not_matching_dropped"] == "4"


@pytest.mark.asyncio
async def test_sign_ins_summary_counts():
    findings, _ = await _sign_ins([
        _sign_in(when="2026-12-18T12:00:00Z"),
        _sign_in(when="2026-12-18T11:00:00Z", code=50126, reason="Bad password",
                 address="198.51.100.9", country="BR", risk="high",
                 auth="singleFactorAuthentication", client="IMAP4"),
        _sign_in(when="2026-12-18T10:00:00Z", upn="bob@corp.example", uid=BOB_ID,
                 risk="hidden", client="Mobile Apps and Desktop clients"),
    ])
    head = findings[0]
    assert head.title == "Sign-ins: 3 interactive in the last 24 hours, 1 failed"
    assert [(e.key, e.value) for e in head.evidence] == [
        ("part", "summary"), ("sign_ins_read", "3"), ("scan_complete", "yes"),
        ("window_hours", "24"), ("kind", "interactive"),
        ("not_counted", "non-interactive sign-ins"), ("failed", "1"),
        ("failed_codes", "50126: 1"), ("succeeded", "2"),
        ("distinct_users", "2"), ("distinct_addresses", "2"), ("distinct_countries", "2"),
        ("risky", "1"), ("mfa_required", "2"), ("legacy_client", "1"),
    ]
    rows = _rows(findings)
    assert [_ev(r)["time"] for r in rows] == [
        "2026-12-18T12:00:00Z", "2026-12-18T11:00:00Z", "2026-12-18T10:00:00Z"]
    assert rows[0].title == "Sign-in succeeded: ada@corp.example from PT"
    assert rows[0].finding_type.value == "hunt_result"
    assert rows[0].entity.kind.value == "user" and rows[0].entity.id == UID
    assert _ev(rows[0]) == {
        "time": "2026-12-18T12:00:00Z", "application": "Office Portal",
        "resource": "Graph API", "address": "203.0.113.7", "city": "Lisbon",
        "country": "PT", "outcome": "succeeded", "client": "Browser",
        "conditional_access": "success", "device_compliant": "true",
        "device_managed": "false", "risk_level": "none",
        "authentication_requirement": "multiFactorAuthentication"}
    assert rows[1].title == "Sign-in failed: ada@corp.example from BR"
    assert _ev(rows[1])["error_code"] == "50126"
    assert _ev(rows[1])["failure_reason"] == "Bad password"


@pytest.mark.asyncio
async def test_sign_ins_rows_are_newest_first_and_cut_with_a_note():
    records = [_sign_in(when=f"2026-12-18T10:{i:02d}:00Z") for i in range(30)]
    findings, _ = await _sign_ins(records, limit=5)
    assert [_ev(r)["time"][14:16] for r in _rows(findings)] == ["29", "28", "27", "26", "25"]
    note = _ev(findings[-1])
    assert note["part"] == "note" and note["shown"] == "5" and note["total"] == "30"
    assert "hostname" not in findings[-1].recommended_action.summary


@pytest.mark.asyncio
async def test_sign_ins_scan_at_the_cap_reads_at_least():
    records = [_sign_in(when=f"2026-12-18T{i // 60:02d}:{i % 60:02d}:00Z") for i in range(1000)]
    findings, _ = await _sign_ins(records, more=True)
    head = findings[0]
    assert _ev(head)["sign_ins_read"] == "at least 1000" and _ev(head)["scan_complete"] == "no"
    assert head.title == (
        "Sign-ins: at least 1000 interactive in the last 24 hours, at least 0 failed")
    assert _ev(head)["failed"] == "at least 0" and _ev(head)["succeeded"] == "at least 1000"
    assert _ev(head)["distinct_users"] == "at least 1"
    note = findings[-1]
    assert _ev(note)["part"] == "note" and "total" not in _ev(note)
    assert "at least 1000" in note.recommended_action.summary


@pytest.mark.asyncio
async def test_sign_ins_zero_records_wording():
    findings, _ = await _sign_ins(user="ada@corp.example", kind="non_interactive",
                                  hours_back=72)
    assert len(findings) == 1 and _ev(findings[0])["part"] == "summary"
    assert findings[0].title == (
        "No non-interactive sign-ins found for ada@corp.example in the last 72 hours. "
        "This does not show the account is unused.")
    assert _ev(findings[0])["not_counted"] == "interactive sign-ins"
    findings, _ = await _sign_ins(ip_address="203.0.113.7", outcome="failed")
    assert findings[0].title == (
        "No failed interactive sign-ins found from 203.0.113.7 in the last 24 hours.")
    findings, _ = await _sign_ins()
    assert findings[0].title == "No interactive sign-ins found in the last 24 hours."


@pytest.mark.asyncio
async def test_sign_ins_severity_follows_platform_risk_only():
    findings, _ = await _sign_ins([
        _sign_in(when="2026-12-18T12:00:00Z", risk="high"),
        _sign_in(when="2026-12-18T11:00:00Z", risk="medium"),
        _sign_in(when="2026-12-18T10:00:00Z", risk="hidden"),
        # a failure from an unusual place with no platform risk stays info
        _sign_in(when="2026-12-18T09:00:00Z", code=50126, country="KP", risk="none"),
        _sign_in(when="2026-12-18T08:00:00Z", riskLevelDuringSignIn=None),
    ])
    assert [r.severity.value for r in _rows(findings)] == [
        "high", "medium", "info", "info", "info"]


@pytest.mark.asyncio
async def test_sign_ins_missing_fields_do_not_break_a_row():
    record = {"createdDateTime": "2026-12-18T10:00:00Z", "userId": UID,
              "signInEventTypes": ["interactiveUser"], "status": {"errorCode": 0},
              "location": None, "deviceDetail": None}
    findings, _ = await _sign_ins([record])
    row = _rows(findings)[0]
    assert row.title == f"Sign-in succeeded: {UID} from unknown location"
    assert _ev(row)["country"] == "unknown" and _ev(row)["device_compliant"] == "unknown"


@pytest.mark.asyncio
async def test_sign_ins_select_lists_only_used_fields():
    _, calls = await _sign_ins()
    assert set(_log_calls(calls)[0]["$select"].split(",")) == {
        "createdDateTime", "userPrincipalName", "userId", "appDisplayName",
        "resourceDisplayName", "ipAddress", "location", "status", "clientAppUsed",
        "conditionalAccessStatus", "deviceDetail", "riskLevelDuringSignIn",
        "authenticationRequirement", "signInEventTypes"}


@pytest.mark.parametrize("given,shown", [(100000, "720"), (0, "1"), ("abc", "24")])
@pytest.mark.asyncio
async def test_sign_ins_window_is_clamped(given, shown):
    findings, _ = await _sign_ins(hours_back=given)
    assert _ev(findings[0])["window_hours"] == shown


@pytest.mark.asyncio
async def test_sign_ins_permission_missing():
    findings, _ = await _sign_ins(status=403)
    assert len(findings) == 1 and "AuditLog.Read.All" in findings[0].title
    assert "Entra ID P1" in findings[0].recommended_action.summary


@pytest.mark.asyncio
async def test_server_registers_list_sign_ins():
    from f0_entra_mcp import server

    tools = {t.name: t for t in await server.mcp.list_tools()}
    assert len(tools) == 8
    props = tools["list_sign_ins"].input_schema["properties"]
    assert props["outcome"]["enum"] == ["all", "failed", "succeeded"]
    assert props["kind"]["enum"] == ["interactive", "non_interactive"]
    assert props["outcome"]["default"] == "all" and props["kind"]["default"] == "interactive"
    assert props["user"]["default"] == "" and props["ip_address"]["default"] == ""
    assert props["hours_back"]["default"] == 24 and props["limit"]["default"] == 25
    assert set(props) == {"user", "ip_address", "outcome", "kind", "hours_back", "limit"}


# --- identity depth: fixes from the whole-branch review -------------------------------

GROUP_ID = "33333333-4444-5555-6666-777777777777"
SP_ID = "44444444-5555-6666-7777-888888888888"


def _listed(finding, prefix) -> dict[str, str]:
    """{name: count} from numbered evidence such as sensitive_1 = "Add member to role: 2"."""
    out = {}
    for e in finding.evidence:
        if re.fullmatch(rf"{prefix}_\d+", e.key):
            name, _, count = e.value.rpartition(": ")
            out[name] = count
    return out


def _redacted(finding):
    from f0_sectools_core.redaction.redact import redact_finding

    return redact_finding(finding)


@pytest.mark.asyncio
async def test_changes_summary_counts_survive_redaction():
    # A count must not sit under a key that names the operation: "password", "secret"
    # and "credentials" in a key make core redaction blank the value.
    from f0_sectools_core.redaction.patterns import REDACTED

    findings, _ = await _changes(records=[
        _change("Reset user password"),
        _change("Add service principal credentials", "ApplicationManagement"),
        _change("Update application \u2013 Certificates and secrets management ",
                "ApplicationManagement"),
        _change("Update authorization policy", "AuthorizationPolicy"),
    ])
    head = _redacted(findings[0])
    assert REDACTED not in [e.value for e in head.evidence]
    assert _listed(head, "sensitive") == {
        "Add service principal credentials": "1",
        "Reset user password": "1",
        "Update application \u2013 Certificates and secrets management": "1",
    }
    assert _listed(head, "category") == {
        "ApplicationManagement": "2", "AuthorizationPolicy": "1", "UserManagement": "1"}
    assert _ev(head)["sensitive_total"] == "3"


@pytest.mark.asyncio
async def test_changes_summary_lists_are_ordered_by_count_and_say_at_least_when_cut():
    records = [_change("Add member to role", "RoleManagement") for _ in range(666)]
    records += [_change("Reset user password") for _ in range(334)]
    findings, _ = await _changes(records=records, more=True)
    head = _ev(findings[0])
    assert head["sensitive_1"] == "Add member to role: at least 666"
    assert head["sensitive_2"] == "Reset user password: at least 334"
    assert head["category_1"] == "RoleManagement: at least 666"


@pytest.mark.asyncio
async def test_mfa_method_counts_survive_redaction():
    from f0_sectools_core.redaction.patterns import REDACTED

    findings, _ = await _mfa(method_mix=[
        {"authenticationMethod": "microsoftAuthenticatorPasswordless", "userCount": 7},
        {"authenticationMethod": "mobilePhone", "userCount": 12},
    ])
    head = _redacted(findings[0])
    assert REDACTED not in [e.value for e in head.evidence]
    assert _listed(head, "method") == {
        "mobilePhone": "12", "microsoftAuthenticatorPasswordless": "7"}


@pytest.mark.asyncio
async def test_changes_plain_name_actor_is_read_as_an_application_and_says_so():
    # "Ada Lovelace" is not a sign-in name or an object id, so it can only be matched as
    # an application's name. With nothing found, the answer must not read as "Ada
    # changed nothing".
    findings, calls = await _changes(actor="Ada Lovelace", records=[])
    head = findings[0]
    assert "initiatedBy/app/displayName eq 'Ada Lovelace'" in _audit_filter(calls)
    assert _ev(head)["actor_match"] == "application name, scanned records only"
    assert "sign-in name" in head.recommended_action.summary
    assert "application" in head.title


@pytest.mark.asyncio
async def test_changes_application_actor_with_results_carries_the_match_note():
    findings, _ = await _changes(actor="provisioning", records=[
        _change(app="Provisioning"), _change()])
    assert len(_rows(findings)) == 1
    assert _ev(findings[0])["actor_match"] == "application name"


@pytest.mark.asyncio
async def test_changes_actor_no_longer_in_the_directory_is_matched_over_the_log():
    # The log keeps a deleted account's changes; /users no longer knows the account.
    findings, calls = await _changes(actor="Ghost@corp.example", records=[
        _change(actor="ghost@corp.example", actor_id="gone-1"), _change()])
    head = _ev(findings[0])
    assert [r.evidence[4].value for r in _rows(findings)] == ["ghost@corp.example"]
    assert head["actor_lookup"] == "not found"
    assert head["actor_match"] == "scanned records only"
    assert "initiatedBy" not in _audit_filter(calls)


@pytest.mark.asyncio
async def test_changes_target_no_longer_in_the_directory_is_still_read():
    findings, calls = await _changes(target="ghost@corp.example", records=[
        _change(targets=[_target("Ghost", "ghost@corp.example", "User", "gone-1")]),
        _change()])
    assert len(_rows(findings)) == 1
    assert "t/userPrincipalName eq 'ghost@corp.example'" in _audit_filter(calls)
    assert _ev(findings[0])["target_lookup"] == "not found"


@pytest.mark.asyncio
async def test_changes_object_id_that_is_not_a_user_matches_a_target_by_id():
    findings, calls = await _changes(target=GROUP_ID.upper(), records=[
        _change("Add member to group", "GroupManagement",
                targets=[_target("Helpdesk Admins", None, "Group", GROUP_ID)]),
        _change()])
    head = _ev(findings[0])
    assert len(_rows(findings)) == 1
    assert head["target_lookup"] == "not found"
    assert head["target_match"] == "scanned records only"
    assert "targetResources" not in _audit_filter(calls)


@pytest.mark.asyncio
async def test_changes_object_id_actor_matches_a_service_principal():
    by = {"user": None,
          "app": {"displayName": "Provisioning", "servicePrincipalId": SP_ID}}
    findings, _ = await _changes(actor=SP_ID, records=[_change(by=by), _change()])
    assert len(_rows(findings)) == 1
    assert _ev(findings[0])["actor_lookup"] == "not found"


def _audit_filters(calls) -> list[str]:
    return [p["$filter"] for path, p in calls if path.endswith("/directoryAudits")]


# The live check found the platform's name filters match the exact spelling, case
# included. A name in another case must still be found: when the filtered scan keeps
# nothing, the window is read again without the name clauses and matched here.
@pytest.mark.asyncio
async def test_changes_application_actor_in_another_case_is_found_by_a_second_scan():
    findings, calls = await _changes(actor="provisioning service", platform=_exact_names,
                                     records=[_change(app="Provisioning Service"), _change()])
    first, second = _audit_filters(calls)
    assert "initiatedBy/app/displayName eq 'provisioning service'" in first
    assert "initiatedBy" not in second
    assert [_ev(r)["actor"] for r in _rows(findings)] == ["Provisioning Service"]
    assert _ev(findings[0])["actor_match"] == "application name, scanned records only"
    assert _ev(findings[0])["changes_read"] == "1"


@pytest.mark.asyncio
async def test_changes_application_actor_as_stored_needs_one_scan():
    findings, calls = await _changes(actor="Provisioning Service", platform=_exact_names,
                                     records=[_change(app="Provisioning Service"), _change()])
    assert len(_audit_filters(calls)) == 1 and len(_rows(findings)) == 1
    assert _ev(findings[0])["actor_match"] == "application name"


@pytest.mark.asyncio
async def test_changes_target_display_name_in_another_case_is_found_by_a_second_scan():
    findings, calls = await _changes(target="helpdesk admins", platform=_exact_names, records=[
        _change("Add member to group", "GroupManagement",
                targets=[_target("Helpdesk Admins", None, "Group", GROUP_ID)]),
        _change()])
    first, second = _audit_filters(calls)
    assert "t/displayName eq 'helpdesk admins'" in first and "targetResources" not in second
    assert len(_rows(findings)) == 1
    assert _ev(findings[0])["target_match"] == "scanned records only"


@pytest.mark.asyncio
async def test_changes_target_sign_in_name_the_log_spells_differently_is_found():
    # The directory stores bob@corp.example; this log wrote the name in another case.
    findings, calls = await _changes(target="bob@corp.example", platform=_exact_names, records=[
        _change(targets=[_target("Bob Stone", "Bob@Corp.Example", "User", BOB_ID)]),
        _change(targets=[_target("Ada", "ada@corp.example", "User", UID)])])
    assert len(_audit_filters(calls)) == 2 and len(_rows(findings)) == 1
    assert _ev(findings[0])["target_match"] == "scanned records only"


@pytest.mark.asyncio
async def test_changes_nothing_found_by_either_scan_reads_as_none_after_two_scans():
    findings, calls = await _changes(target="helpdesk admins", platform=_exact_names,
                                     records=[_change()])
    assert len(_audit_filters(calls)) == 2 and len(findings) == 1
    assert findings[0].title == (
        "No directory changes found for this filter in the last 24 hours")
    assert _ev(findings[0])["target_match"] == "scanned records only"


@pytest.mark.asyncio
async def test_changes_second_scan_cut_at_the_cap_says_at_least():
    records = [_change(when=f"2026-12-18T{i // 60:02d}:{i % 60:02d}:00Z") for i in range(999)]
    records.append(_change(app="Provisioning Service"))

    def platform(flt, recs):
        return [] if "initiatedBy" in flt else recs

    with respx.mock as router:
        from f0_entra_mcp.tools import list_directory_changes

        _token(router)
        router.get(AUDITS).mock(side_effect=lambda request: httpx.Response(200, json=(
            {"value": []} if "initiatedBy" in dict(request.url.params).get("$filter", "")
            else {"value": records, "@odata.nextLink": AUDITS + "?$skiptoken=x"})))
        async with GraphClient(CFG) as gc:
            findings = await list_directory_changes(gc, actor="provisioning service")
    head = _ev(findings[0])
    assert head["changes_read"] == "at least 1" and head["scan_complete"] == "no"


@pytest.mark.asyncio
async def test_changes_filter_refused_by_the_platform_is_a_finding():
    findings, _ = await _changes(status=400, target="Helpdesk Admins")
    assert len(findings) == 1
    assert findings[0].title == "The directory audit log refused this filter (HTTP 400)"
    assert "Helpdesk" not in findings[0].model_dump_json()


@pytest.mark.asyncio
async def test_sign_ins_filter_refused_by_the_platform_is_a_finding():
    findings, _ = await _sign_ins(status=400, ip_address="203.0.113.7")
    assert len(findings) == 1
    assert findings[0].title == "The Entra sign-in log refused this filter (HTTP 400)"


@pytest.mark.asyncio
async def test_changes_page_is_at_most_50_rows():
    records = [_change(when=f"2026-12-18T10:{i:02d}:00Z") for i in range(60)]
    findings, _ = await _changes(records=records, limit=100)
    assert len(_rows(findings)) == 50
    assert "max 50" in findings[-1].recommended_action.summary


@pytest.mark.asyncio
async def test_sign_ins_page_is_at_most_50_rows():
    records = [_sign_in(when=f"2026-12-18T10:{i:02d}:00Z") for i in range(60)]
    findings, _ = await _sign_ins(records, limit=100)
    assert len(_rows(findings)) == 50
    assert "max 50" in findings[-1].recommended_action.summary


@pytest.mark.asyncio
async def test_sign_ins_unknown_name_points_to_the_object_id():
    findings, _ = await _sign_ins([_sign_in()], user="ghost@corp.example")
    hint = findings[0].recommended_action.summary
    assert "deleted" in hint and "object id" in hint


@pytest.mark.asyncio
async def test_sign_ins_all_dropped_by_the_recheck_does_not_read_as_none():
    # The endpoint is beta. If a field the re-check reads goes missing, every record is
    # dropped; that is "could not confirm", never "no sign-ins".
    findings, _ = await _sign_ins(
        [_sign_in(types=()) for _ in range(3)], user="ada@corp.example")
    f = findings[0]
    assert len(findings) == 1 and not f.title.startswith("No ")
    assert f.title == (
        "Sign-ins not confirmed for ada@corp.example: 3 records came back and none "
        "passed the tool's own check of the filters")
    assert _ev(f)["not_matching_dropped"] == "3" and _ev(f)["sign_ins_read"] == "0"


@pytest.mark.asyncio
async def test_sign_ins_summary_lists_the_commonest_error_codes():
    records = [_sign_in(code=50126) for _ in range(3)] + [_sign_in(code=50074), _sign_in()]
    findings, _ = await _sign_ins(records)
    head = _ev(findings[0])
    assert head["failed"] == "4"
    assert head["failed_codes"] == "50126: 3; 50074: 1"
    assert "interrupted" in findings[0].recommended_action.summary


@pytest.mark.asyncio
async def test_sign_ins_without_failures_carry_no_error_code_list():
    findings, _ = await _sign_ins([_sign_in()])
    assert "failed_codes" not in _ev(findings[0])


@pytest.mark.asyncio
async def test_conditional_access_page_puts_disabled_then_report_only_first():
    policies = [_policy(f"E{i}") for i in range(28)]
    policies += [_policy("Report", state="enabledForReportingButNotEnforced"),
                 _policy("Off", state="disabled")]
    findings = await _ca_limited(policies)
    assert [r.entity.name for r in _rows(findings)[:3]] == ["Off", "Report", "E0"]
    hint = findings[-1].recommended_action.summary
    assert "severity_min" not in hint and "limit" in hint


# --- the sensitive-operation list, as the operator set it (2026-12-19) ----------------

def test_sensitive_operations_are_the_operators_list():
    from f0_entra_mcp.tools import _SENSITIVE_OPERATIONS

    assert _SENSITIVE_OPERATIONS == {
        "add member to role", "add eligible member to role",
        "add member to role in pim completed (permanent)",
        "remove member from role", "remove eligible member from role",
        "remove member from role in pim completed (permanent)",
        "add service principal credentials",
        "update application - certificates and secrets management",
        "consent to application", "add delegated permission grant",
        "add app role assignment to service principal",
        "add owner to application", "add owner to service principal",
        "add policy", "update policy", "delete policy",
        "add conditional access policy", "update conditional access policy",
        "delete conditional access policy",
        "add unverified domain", "set domain authentication",
        "set federation settings on domain",
        "admin registered security info", "admin updated security info",
        "user deleted security info",
        "reset user password", "disable account",
        "update device local administrator password",
    }


@pytest.mark.parametrize("operation,category", [
    ("Remove member from role", "RoleManagement"),
    ("Remove eligible member from role", "RoleManagement"),
    ("Remove member from role in PIM completed (permanent)", "RoleManagement"),
    ("Add unverified domain", "DirectoryManagement"),
    ("Set domain authentication", "DirectoryManagement"),
    ("Set federation settings on domain", "DirectoryManagement"),
    ("Add Conditional Access policy", "Policy"),
    ("Update Conditional Access policy", "Policy"),
    ("Delete Conditional Access policy", "Policy"),
])
@pytest.mark.asyncio
async def test_changes_operations_the_operator_added_are_sensitive(operation, category):
    findings, _ = await _changes(records=[_change(operation, category)])
    assert _rows(findings)[0].severity.value == "medium"
    assert _listed(findings[0], "sensitive") == {operation: "1"}


@pytest.mark.asyncio
async def test_changes_a_user_changing_their_own_password_is_not_sensitive():
    findings, _ = await _changes(records=[_change("Change user password")])
    assert _rows(findings)[0].severity.value == "info"
    assert _ev(findings[0])["sensitive_total"] == "0"


def _app_update(*props):
    return _change("Update application", "ApplicationManagement", targets=[
        _target("Payroll App", None, "Application", "app-1",
                props=[(p, "[]", "[x]") for p in props])])


@pytest.mark.asyncio
async def test_changes_application_update_is_sensitive_only_when_redirect_uris_change():
    findings, _ = await _changes(records=[
        _app_update("DisplayName"), _app_update("Included Updated Properties", "appaddress")])
    rows = _rows(findings)
    assert [r.severity.value for r in rows] == ["medium", "info"]
    assert _ev(rows[0])["changed_2"].startswith("appaddress: ")
    assert _listed(findings[0], "sensitive") == {"Update application (redirect URIs)": "1"}
    assert _ev(findings[0])["sensitive_total"] == "1"


def _group_add(group_id, name="Some Group"):
    return _change("Add member to group", "GroupManagement", targets=[
        _target(), _target(name, None, "Group", group_id)])


@pytest.mark.asyncio
async def test_changes_group_add_is_sensitive_only_for_a_role_assignable_group():
    findings, calls = await _changes(records=[
        _group_add(GROUP_ID), _group_add(ROLE_GROUP_ID.upper(), "Tier 0 Admins")])
    rows = _rows(findings)
    assert [(r.severity.value, r.entity is not None) for r in rows] == [
        ("medium", True), ("info", True)]
    assert _listed(findings[0], "sensitive") == {
        "Add member to group (role-assignable)": "1"}
    groups = [p for path, p in calls if path.endswith("/groups")]
    assert len(groups) == 1 and groups[0]["$filter"] == "isAssignableToRole eq true"
    assert "role_assignable_groups" not in _ev(findings[0])


@pytest.mark.parametrize("status", [403, 400, 500])
@pytest.mark.asyncio
async def test_changes_group_list_not_read_is_said_and_no_group_add_is_raised(status):
    findings, _ = await _changes(groups_status=status, records=[_group_add(ROLE_GROUP_ID)])
    assert _rows(findings)[0].severity.value == "info"
    assert _ev(findings[0])["sensitive_total"] == "0"
    assert _ev(findings[0])["role_assignable_groups"] == "not read"


@pytest.mark.asyncio
async def test_changes_without_a_group_add_do_not_read_the_groups():
    _, calls = await _changes(records=[_change()])
    assert not [path for path, _ in calls if path.endswith("/groups")]


@pytest.mark.asyncio
async def test_changes_policy_category_keeps_conditional_access_and_drops_reviews_and_terms():
    findings, _ = await _changes(category="policy", records=[
        _change("Update Conditional Access policy", "Policy", service="Conditional Access"),
        _change("Update policy", "Policy"),
        _change("Create access review", "Policy", service="Access Reviews"),
        _change("Accept Terms Of Use", "Policy", service="Terms Of Use"),
    ])
    assert sorted(_ev(r)["operation"] for r in _rows(findings)) == [
        "Update Conditional Access policy", "Update policy"]
