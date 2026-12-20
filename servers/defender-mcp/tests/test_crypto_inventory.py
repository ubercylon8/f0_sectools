import json

import httpx
import pytest
import respx
from f0_defender_mcp.crypto import (
    _BOUND,
    _QUERIES,
    _cert_flags,
    _count,
    get_cryptography_inventory,
)
from f0_sectools_core.auth.config import PlatformConfig
from f0_sectools_core.auth.graph import GraphClient

CFG = PlatformConfig(tenant_id="t", client_id="c", client_secret="s")
TOKEN_URL = "https://login.microsoftonline.com/t/oauth2/v2.0/token"
GRAPH = "https://graph.microsoft.com/v1.0"
HUNT = GRAPH + "/security/runHuntingQuery"


def _g(self_signed, alg, size, issuer, window, n):
    return {"Self": self_signed, "Alg": alg, "Size": size, "Issuer": issuer,
            "Window": window, "Certificates": n}


GROUPS = [
    _g(True, "sha256rsa", 2048, "", "to_2030", 10),
    _g("true", "sha1rsa", 1024, "", "expired", 4),
    _g(False, "sha256rsa", 2048, "Corp Example CA A", "to_2030", 100),
    _g(0, "sha256rsa", 2048, "Corp Example CA A", "2031_2035", 50),
    _g(False, "sha1rsa", 2048, "Corp Example CA B", "past_2035", 20),
    _g(False, "md5rsa", 2048, "Corp Example CA B", "expired", 5),
    _g(False, "sha256rsa", "1024", "Corp Example CA A", "past_2035", "7"),
    _g(False, "mldsa65", None, "Corp Example CA C", "to_2030", 3),
]
TOTALS = [
    {"Kind": "totals", "Issuer": "", "Devices": 40, "Records": 900, "DisallowedRecords": 12},
    {"Kind": "issuer", "Issuer": "Corp Example CA A", "Devices": 30},
    {"Kind": "issuer", "Issuer": "Corp Example CA B", "Devices": 9},
]


def _mock(router, groups, totals=None, groups_status=200, totals_status=200, seen=None):
    router.post(TOKEN_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    )

    def answer(request):
        kql = json.loads(request.content)["Query"]
        if seen is not None:
            seen.append(kql)
        if kql == _QUERIES["cert_groups"]:
            if groups_status != 200:
                return httpx.Response(groups_status, json={"error": {"message": "nope"}})
            return httpx.Response(200, json={"results": groups})
        if kql == _QUERIES["cert_totals"]:
            if totals_status != 200:
                return httpx.Response(totals_status, json={"error": {"message": "boom"}})
            return httpx.Response(200, json={"results": TOTALS if totals is None else totals})
        return httpx.Response(200, json={"results": []})

    router.post(HUNT).mock(side_effect=answer)


def _ev(finding):
    return {e.key: e.value for e in finding.evidence}


async def _run(view="certificates", limit=25):
    async with GraphClient(CFG) as gc:
        return await get_cryptography_inventory(gc, view, limit)


def test_cert_flags_size_zero_and_null_are_not_short():
    assert _cert_flags("sha256ecdsa", 0)[2] is False
    assert _cert_flags("sha256rsa", None)[2] is False


def test_cert_flags_table():
    assert _cert_flags("md5rsa", 2048) == (True, False, False, False)
    assert _cert_flags("sha1rsa", 1024) == (False, True, True, False)
    assert _cert_flags("sha256rsa", 2047)[2] is True
    assert _cert_flags("sha256rsa", 2048) == (False, False, False, False)
    assert _cert_flags("sha256ecdsa", 256)[2] is False
    assert _cert_flags("mldsa65", 0) == (False, False, False, True)


def test_count():
    assert _count(412, False) == "412"
    assert _count(412, True) == "at least 412"


@pytest.mark.asyncio
async def test_certificates_summary_adds_up_groups():
    with respx.mock as router:
        _mock(router, GROUPS)
        findings = await _run()
    summary = findings[0]
    ev = _ev(summary)
    assert summary.title == (
        "Certificates on Windows devices: 12 of 185 issued certificates are weak; "
        "77 stay valid past 2030"
    )
    assert [e.key for e in summary.evidence] == [
        "part", "scope", "devices_reporting", "certificate_records",
        "disallowed_store_records", "distinct_certificates", "self_signed", "issued",
        "key_size_not_reported", "issued_weak", "issued_sha1", "issued_expired",
        "issued_valid_past_2030", "issued_valid_past_2035", "self_signed_weak",
        "self_signed_sha1", "post_quantum_signatures",
        "algorithm_1", "algorithm_2", "algorithm_3", "algorithm_4", "algorithm_5",
        "groups_complete",
    ]
    assert ev["scope"] == (
        "local-machine certificate stores of Windows devices that report to Defender "
        "Vulnerability Management; the Disallowed store is left out"
    )
    assert ev["devices_reporting"] == "40"
    assert ev["certificate_records"] == "900"
    assert ev["disallowed_store_records"] == "12"
    assert ev["distinct_certificates"] == "199"
    assert ev["self_signed"] == "14"
    assert ev["issued"] == "185"
    assert ev["key_size_not_reported"] == "3"
    assert ev["issued_weak"] == "12"
    assert ev["issued_sha1"] == "20"
    assert ev["issued_expired"] == "5"
    assert ev["issued_valid_past_2030"] == "77"
    assert ev["issued_valid_past_2035"] == "27"
    assert ev["self_signed_weak"] == "4"
    assert ev["self_signed_sha1"] == "4"
    assert ev["post_quantum_signatures"] == "3"
    assert ev["algorithm_1"] == "sha256rsa 2048: 150"
    assert ev["algorithm_2"] == "sha1rsa 2048: 20"
    assert ev["algorithm_3"] == "sha256rsa 1024: 7"
    assert ev["algorithm_4"] == "md5rsa 2048: 5"
    assert ev["algorithm_5"] == "mldsa65 (size not reported): 3"
    assert ev["groups_complete"] == "yes"


@pytest.mark.asyncio
async def test_certificates_key_size_not_reported_is_its_own_line_and_not_weak():
    groups = [
        _g(False, "sha256ecdsa", 0, "Corp Example CA A", "to_2030", 6),
        _g(False, "sha256rsa", None, "Corp Example CA A", "to_2030", 4),
    ]
    with respx.mock as router:
        _mock(router, groups)
        findings = await _run()
    ev = _ev(findings[0])
    assert ev["key_size_not_reported"] == "10"
    assert ev["issued_weak"] == "0"
    assert ev["algorithm_1"] == "sha256ecdsa (size not reported): 6"


@pytest.mark.asyncio
async def test_certificates_sha1_with_short_key_counts_in_both():
    groups = [_g(False, "sha1rsa", 1024, "Corp Example CA A", "to_2030", 8)]
    with respx.mock as router:
        _mock(router, groups)
        findings = await _run()
    ev = _ev(findings[0])
    assert ev["issued_weak"] == "8"
    assert ev["issued_sha1"] == "8"
    row = _ev(findings[1])
    assert row["weak"] == "8" and row["sha1"] == "8"


@pytest.mark.asyncio
async def test_certificate_rows_content():
    with respx.mock as router:
        _mock(router, GROUPS)
        findings = await _run()
    rows = findings[1:]
    assert [r.title for r in rows] == [
        "Issuer: Corp Example CA A", "Issuer: Corp Example CA B", "Issuer: Corp Example CA C"
    ]
    assert [e.key for e in rows[0].evidence] == [
        "issuer", "certificates", "devices", "weak", "sha1", "valid_past_2030"]
    a = _ev(rows[0])
    assert (a["certificates"], a["devices"], a["weak"], a["sha1"], a["valid_past_2030"]) == (
        "157", "30", "7", "0", "57")
    assert _ev(rows[2])["devices"] == "not read"
    assert rows[0].entity is None
    assert rows[0].severity.value == "info"


@pytest.mark.asyncio
async def test_certificates_rows_are_per_issuer_and_bounded():
    groups = [_g(False, "sha256rsa", 2048, f"Corp Example CA {i:02d}", "to_2030", 1 + i)
              for i in range(30)]
    with respx.mock as router:
        _mock(router, groups)
        findings = await _run(limit=5)
    assert len(findings) == 1 + 5 + 1
    assert "Showing 5 of 30" in findings[-1].title


@pytest.mark.asyncio
async def test_certificates_totals_failure_reads_not_read():
    with respx.mock as router:
        _mock(router, GROUPS, totals_status=500)
        findings = await _run()
    ev = _ev(findings[0])
    assert ev["devices_reporting"] == "not read"
    assert ev["certificate_records"] == "not read"
    assert ev["disallowed_store_records"] == "not read"
    assert _ev(findings[1])["devices"] == "not read"


@pytest.mark.asyncio
async def test_certificates_cut_groups_read_at_least():
    groups = [_g(False, "sha256rsa", 2048, f"Corp Example CA {i}", "to_2030", 1)
              for i in range(_BOUND)]
    with respx.mock as router:
        _mock(router, groups)
        findings = await _run()
    ev = _ev(findings[0])
    assert ev["groups_complete"] == "no"
    assert ev["distinct_certificates"].startswith("at least")
    assert ev["issued"] == f"at least {_BOUND}"
    assert "at least" in findings[0].title


@pytest.mark.asyncio
async def test_certificates_missing_table_is_a_finding_not_none_found():
    with respx.mock as router:
        _mock(router, [], groups_status=400)
        findings = await _run()
    assert len(findings) == 1
    assert findings[0].title == (
        "Defender cryptography inventory: the certificates view could not be read")
    action = findings[0].recommended_action.summary
    assert "DeviceTvmCertificateInfo" in action
    assert "Defender Vulnerability Management" in action
    assert "not" in action and "none found" in action
    assert not any(e.key == "part" for e in findings[0].evidence)


@pytest.mark.asyncio
async def test_certificates_permission_missing_names_the_permission():
    with respx.mock as router:
        _mock(router, [], groups_status=403)
        findings = await _run()
    assert len(findings) == 1
    assert "ThreatHunting.Read.All" in json.dumps(findings[0].model_dump(), default=str)


@pytest.mark.asyncio
async def test_other_views_are_bad_arg_for_now():
    with respx.mock as router:
        _mock(router, GROUPS)
        findings = await _run(view="nonsense")
    assert findings[0].title == "Unsupported view 'nonsense'"


def test_query_leaves_the_disallowed_store_out():
    assert "\\Disallowed\\" in _QUERIES["cert_groups"]
    assert set(_QUERIES) == {
        "cert_groups", "cert_totals", "openssl_sets", "openssl_files", "platform_builds"}


@pytest.mark.asyncio
@pytest.mark.parametrize("limit", [1, 25, 100, 99999])
async def test_no_query_takes_text_from_the_arguments(limit):
    seen: list[str] = []
    with respx.mock as router:
        _mock(router, GROUPS, seen=seen)
        await _run(view="certificates", limit=limit)
    assert seen
    assert all(q in _QUERIES.values() for q in seen)


@pytest.mark.asyncio
async def test_server_registers_get_cryptography_inventory():
    from f0_defender_mcp import server

    tools = {t.name: t for t in await server.mcp.list_tools()}
    tool = tools["get_cryptography_inventory"]
    assert set(tool.input_schema["properties"]["view"]["enum"]) == {
        "certificates", "libraries", "platforms"}
    assert "limit" in tool.input_schema["properties"]
