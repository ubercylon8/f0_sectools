import httpx
import pytest
import respx
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.graph import GraphClient, GraphError, odata_quote

CFG = PlatformConfig(tenant_id="t", client_id="c", client_secret="s")
TOKEN_URL = "https://login.microsoftonline.com/t/oauth2/v2.0/token"


def _token_route(router):
    router.post(TOKEN_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    )


@pytest.mark.asyncio
async def test_get_all_follows_nextlink():
    base = "https://graph.microsoft.com/v1.0/security/incidents"
    with respx.mock as router:
        _token_route(router)
        # Two successive pages from the SAME endpoint: page 1 carries a nextLink,
        # page 2 ends the sequence. Modelling this as a response sequence on one
        # route (rather than two URL-distinct routes) avoids respx matching the
        # query-less route greedily for the follow-up request.
        router.get(base).mock(
            side_effect=[
                httpx.Response(
                    200,
                    json={"value": [{"id": "1"}], "@odata.nextLink": base + "?$skiptoken=abc"},
                ),
                httpx.Response(200, json={"value": [{"id": "2"}]}),
            ]
        )
        async with GraphClient(CFG) as gc:
            items = await gc.get_all("/security/incidents")
    assert [i["id"] for i in items] == ["1", "2"]


@pytest.mark.asyncio
async def test_get_raises_grapherror_on_403():
    with respx.mock as router:
        _token_route(router)
        router.get("https://graph.microsoft.com/v1.0/security/incidents").mock(
            return_value=httpx.Response(403, json={"error": {"message": "Forbidden"}})
        )
        async with GraphClient(CFG) as gc:
            with pytest.raises(GraphError) as e:
                await gc.get("/security/incidents")
    assert e.value.status == 403


def test_odata_quote_doubles_single_quotes():
    assert odata_quote("lap-01") == "'lap-01'"
    assert odata_quote("o'brien") == "'o''brien'"
    assert odata_quote("x' or deviceName ne '") == "'x'' or deviceName ne '''"


# --- get_up_to: a capped read -------------------------------------------------

def _pages(base: str, sizes: list[int], last_has_next: bool = False) -> list[httpx.Response]:
    out, n = [], 0
    for i, size in enumerate(sizes):
        body: dict = {"value": [{"id": str(n + j)} for j in range(size)]}
        n += size
        if i < len(sizes) - 1 or last_has_next:
            body["@odata.nextLink"] = f"{base}?$skiptoken={i}"
        out.append(httpx.Response(200, json=body))
    return out


@pytest.mark.asyncio
async def test_get_up_to_stops_at_the_cap_and_reports_more():
    base = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    with respx.mock as router:
        _token_route(router)
        route = router.get(base).mock(side_effect=_pages(base, [2, 2, 2]))
        async with GraphClient(CFG) as gc:
            items, more = await gc.get_up_to("/auditLogs/directoryAudits", cap=3)
    assert [i["id"] for i in items] == ["0", "1", "2"]
    assert more is True
    assert route.call_count == 2  # the third page is never asked for


@pytest.mark.asyncio
async def test_get_up_to_reads_all_pages_under_the_cap():
    base = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    with respx.mock as router:
        _token_route(router)
        router.get(base).mock(side_effect=_pages(base, [2, 1]))
        async with GraphClient(CFG) as gc:
            items, more = await gc.get_up_to(
                "/auditLogs/directoryAudits", {"$top": 1000}, cap=10
            )
    assert [i["id"] for i in items] == ["0", "1", "2"]
    assert more is False


@pytest.mark.asyncio
async def test_get_up_to_page_larger_than_asked_is_cut_to_the_cap():
    # A page is not always the size asked for: five come back for a cap of three.
    base = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    with respx.mock as router:
        _token_route(router)
        router.get(base).mock(side_effect=_pages(base, [5]))
        async with GraphClient(CFG) as gc:
            items, more = await gc.get_up_to("/auditLogs/directoryAudits", cap=3)
    assert len(items) == 3 and more is True


@pytest.mark.asyncio
async def test_get_up_to_exactly_the_cap_with_a_next_link_reports_more():
    base = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    with respx.mock as router:
        _token_route(router)
        router.get(base).mock(side_effect=_pages(base, [3], last_has_next=True))
        async with GraphClient(CFG) as gc:
            items, more = await gc.get_up_to("/auditLogs/directoryAudits", cap=3)
    assert len(items) == 3 and more is True


@pytest.mark.asyncio
async def test_get_up_to_stops_on_a_next_link_that_repeats():
    # Empty pages whose next link never changes must not loop for ever.
    base = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    loop = {"value": [], "@odata.nextLink": f"{base}?$skiptoken=same"}
    with respx.mock as router:
        _token_route(router)
        route = router.get(base).mock(return_value=httpx.Response(200, json=loop))
        async with GraphClient(CFG) as gc:
            items, more = await gc.get_up_to("/auditLogs/directoryAudits", cap=3)
    assert items == [] and more is True
    assert route.call_count == 2  # the first page, and the link once


@pytest.mark.asyncio
async def test_get_up_to_stops_after_max_pages_and_reports_more():
    base = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    with respx.mock as router:
        _token_route(router)
        route = router.get(base).mock(
            side_effect=_pages(base, [0] * 10, last_has_next=True))
        async with GraphClient(CFG) as gc:
            items, more = await gc.get_up_to(
                "/auditLogs/directoryAudits", cap=3, max_pages=4)
    assert items == [] and more is True
    assert route.call_count == 4


@pytest.mark.asyncio
async def test_get_up_to_a_page_without_a_value_list_is_an_empty_page():
    base = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"
    with respx.mock as router:
        _token_route(router)
        router.get(base).mock(return_value=httpx.Response(200, json={"value": None}))
        async with GraphClient(CFG) as gc:
            items, more = await gc.get_up_to("/auditLogs/directoryAudits", cap=3)
    assert items == [] and more is False
