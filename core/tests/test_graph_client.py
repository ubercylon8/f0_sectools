import asyncio
import json

import httpx
import pytest
import respx
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.graph import MAX_RETRIES, GraphClient

CFG = PlatformConfig(tenant_id="t", client_id="c", client_secret="s")
TOKEN_URL = "https://login.microsoftonline.com/t/oauth2/v2.0/token"


@pytest.mark.asyncio
async def test_get_token_uses_custom_scope():
    with respx.mock as router:
        route = router.post(TOKEN_URL).mock(
            return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        )
        sec_scope = "https://api.security.microsoft.com/.default"
        async with GraphClient(
            CFG,
            base_url="https://api.security.microsoft.com/api",
            scope=sec_scope,
        ) as gc:
            await gc.get_token()
        sent = route.calls[0].request
        # scope is URL-encoded in the form body
        assert "api.security.microsoft.com" in httpx.QueryParams(sent.content.decode())["scope"]


@pytest.mark.asyncio
async def test_get_token_defaults_to_graph_scope():
    with respx.mock as router:
        route = router.post(TOKEN_URL).mock(
            return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        )
        async with GraphClient(CFG) as gc:
            await gc.get_token()
        sent = route.calls[0].request
        assert "graph.microsoft.com" in httpx.QueryParams(sent.content.decode())["scope"]


# --- batch_get ---------------------------------------------------------------

BATCH_URL = "https://graph.microsoft.com/v1.0/$batch"


def _token(router):
    router.post(TOKEN_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    )


def _batch_route(router, answer):
    """``answer(url, times_asked)`` -> (status, body, headers) for each requested url."""
    seen: dict[str, int] = {}
    sizes: list[int] = []

    def handler(request):
        reqs = json.loads(request.content)["requests"]
        sizes.append(len(reqs))
        assert len({r["id"] for r in reqs}) == len(reqs)
        out = []
        for r in reqs:
            seen[r["url"]] = seen.get(r["url"], 0) + 1
            status, body, headers = answer(r["url"], seen[r["url"]])
            out.append({"id": r["id"], "status": status, "body": body, "headers": headers})
        return httpx.Response(200, json={"responses": list(reversed(out))})

    router.post(BATCH_URL).mock(side_effect=handler)
    return sizes


@pytest.fixture
def sleeps(monkeypatch):
    calls: list[float] = []

    async def fake_sleep(s):
        calls.append(s)

    monkeypatch.setattr(asyncio, "sleep", fake_sleep)
    return calls


@pytest.mark.asyncio
async def test_batch_get_splits_into_batches_of_20_and_keeps_order():
    urls = [f"/x/{i}" for i in range(45)]
    with respx.mock as router:
        _token(router)
        sizes = _batch_route(router, lambda u, n: (200, {"u": u}, {}))
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(urls)
    assert sorted(sizes) == [5, 20, 20]
    assert got == [(200, {"u": u}) for u in urls]


@pytest.mark.asyncio
async def test_batch_get_passes_item_statuses_through():
    def answer(u, n):
        return {"/a": (200, {"value": [1]}, {}), "/b": (403, {"error": {}}, {}),
                "/c": (404, None, {})}[u]

    with respx.mock as router:
        _token(router)
        _batch_route(router, answer)
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(["/a", "/b", "/c"])
    assert got == [(200, {"value": [1]}), (403, {"error": {}}), (404, {})]


@pytest.mark.asyncio
async def test_batch_get_retries_throttled_items_after_the_longest_retry_after(sleeps):
    def answer(u, n):
        if u == "/slow" and n == 1:
            return 429, {}, {"Retry-After": "2"}
        if u == "/slower" and n == 1:
            return 429, {}, {"retry-after": "5"}
        return 200, {"u": u}, {}

    with respx.mock as router:
        _token(router)
        sizes = _batch_route(router, answer)
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(["/slow", "/ok", "/slower"])
    assert got == [(200, {"u": "/slow"}), (200, {"u": "/ok"}), (200, {"u": "/slower"})]
    assert sizes == [3, 2]
    assert sleeps == [5.0]


@pytest.mark.asyncio
async def test_batch_get_gives_up_on_an_item_throttled_every_round(sleeps):
    def answer(u, n):
        return (429, {}, {}) if u == "/hot" else (200, {"u": u}, {})

    with respx.mock as router:
        _token(router)
        sizes = _batch_route(router, answer)
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(["/hot", "/ok"])
    assert got == [(429, {}), (200, {"u": "/ok"})]
    assert sizes == [2] + [1] * MAX_RETRIES
    assert sleeps == [1.0] * MAX_RETRIES


@pytest.mark.asyncio
async def test_batch_get_item_missing_from_the_response_is_status_zero():
    with respx.mock as router:
        _token(router)
        router.post(BATCH_URL).mock(side_effect=lambda req: httpx.Response(200, json={
            "responses": [{"id": r["id"], "status": 200, "body": {}}
                          for r in json.loads(req.content)["requests"][:1]]}))
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(["/a", "/b"])
    assert got == [(200, {}), (0, {})]


@pytest.mark.asyncio
async def test_batch_get_with_no_urls_sends_nothing():
    with respx.mock as router:
        async with GraphClient(CFG) as gc:
            assert await gc.batch_get([]) == []
        assert not router.calls


@pytest.mark.asyncio
async def test_batch_get_a_failed_batch_call_costs_only_its_own_items():
    urls = [f"/x/{i}" for i in range(45)]
    calls = {"n": 0}

    def handler(request):
        reqs = json.loads(request.content)["requests"]
        # Which batch this is follows from its first url, not from arrival order.
        if reqs[0]["url"] == "/x/20":
            return httpx.Response(503, json={})
        calls["n"] += 1
        return httpx.Response(200, json={"responses": [
            {"id": r["id"], "status": 200, "body": {"u": r["url"]}} for r in reqs]})

    with respx.mock as router:
        _token(router)
        router.post(BATCH_URL).mock(side_effect=handler)
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(urls)
    assert got[:20] == [(200, {"u": u}) for u in urls[:20]]
    assert got[20:40] == [(503, {})] * 20
    assert got[40:] == [(200, {"u": u}) for u in urls[40:]]
    assert calls["n"] == 2


@pytest.mark.asyncio
async def test_batch_get_every_batch_call_answered_403_gives_403_for_every_item():
    with respx.mock as router:
        _token(router)
        router.post(BATCH_URL).mock(return_value=httpx.Response(403, json={}))
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get([f"/x/{i}" for i in range(25)])
    assert got == [(403, {})] * 25


@pytest.mark.asyncio
async def test_batch_get_a_non_graph_error_from_the_transport_still_propagates():
    with respx.mock as router:
        _token(router)
        router.post(BATCH_URL).mock(side_effect=httpx.ConnectError("down"))
        async with GraphClient(CFG) as gc:
            with pytest.raises(httpx.ConnectError):
                await gc.batch_get(["/a"])


@pytest.mark.asyncio
async def test_batch_get_ignores_an_item_id_outside_the_batch():
    def handler(request):
        reqs = json.loads(request.content)["requests"]
        good = [{"id": r["id"], "status": 200, "body": {"u": r["url"]}} for r in reqs[:2]]
        stray = [{"id": "-1", "status": 200, "body": {"u": "stray"}},
                 {"id": "99", "status": 200, "body": {"u": "stray"}},
                 {"id": "abc", "status": 200, "body": {"u": "stray"}}]
        return httpx.Response(200, json={"responses": stray + good})

    with respx.mock as router:
        _token(router)
        router.post(BATCH_URL).mock(side_effect=handler)
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(["/a", "/b", "/c"])
    assert got == [(200, {"u": "/a"}), (200, {"u": "/b"}), (0, {})]


@pytest.mark.asyncio
async def test_batch_get_an_unreadable_retry_after_waits_one_second(sleeps):
    def answer(u, n):
        return (429, {}, {"Retry-After": "soon"}) if n == 1 else (200, {"u": u}, {})

    with respx.mock as router:
        _token(router)
        _batch_route(router, answer)
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get(["/a"])
    assert got == [(200, {"u": "/a"})]
    assert sleeps == [1.0]


@pytest.mark.asyncio
async def test_batch_get_never_has_more_batch_calls_in_flight_than_concurrency():
    flight = {"now": 0, "max": 0}

    async def handler(request):
        flight["now"] += 1
        flight["max"] = max(flight["max"], flight["now"])
        await asyncio.sleep(0)  # let the other batches reach the gate
        await asyncio.sleep(0)
        flight["now"] -= 1
        reqs = json.loads(request.content)["requests"]
        return httpx.Response(200, json={"responses": [
            {"id": r["id"], "status": 200, "body": {}} for r in reqs]})

    with respx.mock as router:
        _token(router)
        router.post(BATCH_URL).mock(side_effect=handler)
        async with GraphClient(CFG) as gc:
            got = await gc.batch_get([f"/x/{i}" for i in range(110)], concurrency=2)
    assert len(got) == 110 and all(s == 200 for s, _ in got)
    assert flight["max"] == 2
