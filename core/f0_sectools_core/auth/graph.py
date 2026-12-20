"""Async Microsoft Graph client: token cache, pagination, 429/401 retry.

Ported from ProjectAchilles' MicrosoftGraphClient (backend/src/services/defender/
graph-client.ts): OAuth2 client-credentials grant, 300s token refresh margin,
``@odata.nextLink`` pagination, ``Retry-After`` backoff, one-shot 401 refresh.
Shared by the Defender and Entra servers (one app registration may serve both).
"""
from __future__ import annotations

import asyncio
import time
from typing import Any

import httpx

from ..redaction.redact import redact_text
from .config import PlatformConfig

TOKEN_REFRESH_MARGIN_S = 300
MAX_RETRIES = 3
BATCH_SIZE = 20  # Microsoft Graph's limit for one JSON batch


def _retry_after(headers: Any) -> float:
    """Seconds from a batch item's ``Retry-After`` header (any case); 1 when absent or bad."""
    if isinstance(headers, dict):
        for name, value in headers.items():
            if str(name).lower() == "retry-after":
                try:
                    return max(0.0, float(value))
                except (TypeError, ValueError):
                    return 1.0
    return 1.0


def odata_quote(value: str) -> str:
    """Quote a string literal for an OData ``$filter``: wrap in single quotes, double any inside.

    Only for a string literal inside ``$filter`` (including function arguments such
    as ``startswith``). Not for ``$search``, and not for a URL path segment: a path
    segment must be percent-encoded instead (``urllib.parse.quote(value, safe="")``).
    """
    return "'" + value.replace("'", "''") + "'"


class GraphError(Exception):
    def __init__(self, status: int, message: str) -> None:
        self.status = status
        self.message = redact_text(message)
        super().__init__(f"Graph HTTP {status}: {self.message}")


class GraphClient:
    def __init__(
        self,
        config: PlatformConfig,
        base_url: str = "https://graph.microsoft.com/v1.0",
        scope: str = "https://graph.microsoft.com/.default",
    ) -> None:
        self._cfg = config
        self.base_url = base_url.rstrip("/")
        self._scope = scope
        self._client = httpx.AsyncClient(verify=config.verify_tls, timeout=60.0)
        self._token: str | None = None
        self._token_exp: float = 0.0

    async def __aenter__(self) -> GraphClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self._client.aclose()

    async def get_token(self) -> str:
        now = time.time()
        if self._token and self._token_exp > now + TOKEN_REFRESH_MARGIN_S:
            return self._token
        url = f"https://login.microsoftonline.com/{self._cfg.tenant_id}/oauth2/v2.0/token"
        data = {
            "grant_type": "client_credentials",
            "client_id": self._cfg.client_id,
            "client_secret": self._cfg.client_secret,
            "scope": self._scope,
        }
        resp = await self._client.post(url, data=data)
        if resp.status_code != 200:
            raise GraphError(resp.status_code, "token request failed")
        payload = resp.json()
        self._token = payload["access_token"]
        self._token_exp = now + int(payload.get("expires_in", 3600))
        return self._token

    def _url(self, path: str) -> str:
        return path if path.startswith("http") else f"{self.base_url}{path}"

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        for attempt in range(MAX_RETRIES + 1):
            token = await self.get_token()
            headers = {"Authorization": f"Bearer {token}"}
            resp = await self._client.request(
                method, self._url(path), params=params, json=json_body, headers=headers
            )
            if resp.status_code == 401 and attempt == 0:
                self._token = None  # force refresh, retry once
                continue
            if resp.status_code == 429 and attempt < MAX_RETRIES:
                await asyncio.sleep(float(resp.headers.get("Retry-After", "1")))
                continue
            if resp.status_code // 100 != 2:
                try:
                    msg = resp.json().get("error", {}).get("message", "")
                except Exception:
                    msg = resp.text
                raise GraphError(resp.status_code, msg or "request failed")
            return resp.json() if resp.content else {}
        raise GraphError(429, "exceeded retry budget")

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        return await self._request("GET", path, params=params)

    async def post(self, path: str, json_body: dict[str, Any]) -> dict[str, Any]:
        return await self._request("POST", path, json_body=json_body)

    async def batch_get(
        self, urls: list[str], *, concurrency: int = 4
    ) -> list[tuple[int, dict[str, Any]]]:
        """GET many relative resource URLs through ``POST /$batch``, 20 to a call.

        Returns one ``(status, body)`` per url, in the order of ``urls``. An item the
        response does not mention is ``(0, {})``. An item answered 429 is sent again
        in a new batch after the longest ``Retry-After`` asked, up to ``MAX_RETRIES``
        rounds; after that it is returned as 429. When the ``POST`` of one batch raises
        ``GraphError``, every item of that batch is ``(e.status, {})`` and the other
        batches go on; that batch is not retried here (``_request`` already retried a
        429). Any other exception (a transport error, a bug) propagates.
        """
        results: dict[int, tuple[int, dict[str, Any]]] = {}
        pending = list(range(len(urls)))
        gate = asyncio.Semaphore(max(1, concurrency))

        async def one_batch(chunk: list[int]) -> dict[int, tuple[int, dict[str, Any]]]:
            body = {"requests": [
                {"id": str(n), "method": "GET", "url": urls[i]} for n, i in enumerate(chunk)]}
            async with gate:
                try:
                    resp = await self.post("/$batch", body)
                except GraphError as e:
                    call_failed.update(chunk)
                    return {i: (e.status, {}) for i in chunk}
            out: dict[int, tuple[int, dict[str, Any]]] = {}
            for item in resp.get("responses") or []:
                if not isinstance(item, dict):
                    continue
                try:
                    n = int(item["id"])
                    status = int(item["status"])
                except (KeyError, ValueError, TypeError):
                    continue
                if not 0 <= n < len(chunk):  # a negative id would index from the end
                    continue
                i = chunk[n]
                payload = item.get("body")
                headers = item.get("headers")
                retry = _retry_after(headers) if status == 429 else 0.0
                out[i] = (status, payload if isinstance(payload, dict) else {})
                if status == 429:
                    throttled[i] = retry
            return out

        throttled: dict[int, float] = {}
        call_failed: set[int] = set()  # a 429 here already used up _request's retries
        for attempt in range(MAX_RETRIES + 1):
            if not pending:
                break
            throttled.clear()
            chunks = [pending[k:k + BATCH_SIZE] for k in range(0, len(pending), BATCH_SIZE)]
            for part in await asyncio.gather(*(one_batch(c) for c in chunks)):
                results.update(part)
            pending = [i for i in pending
                       if i not in call_failed and results.get(i, (0, {}))[0] == 429]
            if pending and attempt < MAX_RETRIES:
                await asyncio.sleep(max(throttled.get(i, 1.0) for i in pending))
        return [results.get(i, (0, {})) for i in range(len(urls))]

    async def get_up_to(
        self, path: str, params: dict[str, Any] | None = None, *, cap: int,
        max_pages: int = 50,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Read pages until `cap` records are held; never more than `cap` are returned.

        The second value is True when the platform had more than was returned: a next
        link was left unfollowed, or a page brought more than the cap. A caller that
        gets True must not present a count of the records as a total.

        At most `max_pages` requests are made, and a next link already followed is not
        followed again: a filter that matches little can page through empty pages, and
        the cap counts records only.
        """
        items: list[dict[str, Any]] = []
        page = await self._request("GET", path, params=params)
        items.extend(page.get("value") or [])
        next_link = page.get("@odata.nextLink")
        followed: set[str] = set()
        pages = 1
        while (
            next_link and len(items) < cap and pages < max_pages
            and next_link not in followed
        ):
            followed.add(next_link)
            page = await self._request("GET", next_link)
            items.extend(page.get("value") or [])
            next_link = page.get("@odata.nextLink")
            pages += 1
        return items[:cap], bool(next_link) or len(items) > cap

    async def get_all(
        self, path: str, params: dict[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        page = await self._request("GET", path, params=params)
        items.extend(page.get("value", []))
        next_link = page.get("@odata.nextLink")
        while next_link:
            page = await self._request("GET", next_link)
            items.extend(page.get("value", []))
            next_link = page.get("@odata.nextLink")
        return items
