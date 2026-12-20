import json

import httpx
import pytest
import respx
from f0_defender_mcp.crypto import (
    _BOUND,
    _QUERIES,
    _cert_flags,
    _count,
    _openssl_class,
    _platform_class,
    _safe_folder,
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
async def test_view_outside_the_enum_is_a_bad_argument_finding():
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


# ---- libraries and platforms ----


NO_RESULTS_KEY = object()  # a 200 answer with no `results` key


def _mock_q(router, answers, seen=None):
    """answers: query name -> list of rows, an int HTTP status for a failure, a
    (status, message) pair, an exception to raise, or NO_RESULTS_KEY."""
    router.post(TOKEN_URL).mock(
        return_value=httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
    )
    by_text = {_QUERIES[k]: v for k, v in answers.items()}

    def answer(request):
        kql = json.loads(request.content)["Query"]
        if seen is not None:
            seen.append(kql)
        got = by_text.get(kql, [])
        if isinstance(got, Exception):
            raise got
        if got is NO_RESULTS_KEY:
            return httpx.Response(200, json={"@odata.context": "x"})
        if isinstance(got, tuple):
            return httpx.Response(got[0], json={"error": {"message": got[1]}})
        if isinstance(got, int):
            return httpx.Response(got, json={"error": {"message": "nope"}})
        return httpx.Response(200, json={"results": got})

    router.post(HUNT).mock(side_effect=answer)


def _set(os_platform, versions, devices):
    return {"OSPlatform": os_platform, "VersionSet": versions, "Devices": devices}


def _folder(folder, devices, files):
    return {"Kind": "folder", "Folder": folder, "Devices": devices, "Files": files}


SETS = [
    _set("Windows11", "1.1.1k|3.5.0", 30),
    _set("Windows11", "3.0.2", "200"),
    _set("Windows11", "3.5.1", 190),
    _set("Ubuntu", "1:1.1.1k-12.el8_9", 50),
    _set("Ubuntu", "unknown", 4),
]
FILES = [
    {"Kind": "located", "Devices": 61, "Folder": "", "Files": 0},
    _folder("program files/vendor tool", 40, 90),
    _folder("windows/system32", 21, 25),
]


def test_openssl_class_table():
    assert _openssl_class("1.1.1k-12.el8_9") == "old"
    assert _openssl_class("1:1.1.1k-12.el8_9") == "old"
    assert _openssl_class("1:3.5.1-1.el9") == "pq"
    assert _openssl_class("3.0.2-0ubuntu1.18") == "mid"
    assert _openssl_class("3.4.0.0") == "mid"
    assert _openssl_class("3.5.0") == "pq"
    assert _openssl_class("4.1.0") == "pq"
    assert _openssl_class("0.9.8") == "old"
    assert _openssl_class("") == "unread"
    assert _openssl_class("unknown") == "unread"


@pytest.mark.asyncio
async def test_libraries_summary_counts_a_device_once_per_class():
    with respx.mock as router:
        _mock_q(router, {"openssl_sets": SETS, "openssl_files": FILES})
        findings = await _run(view="libraries")
    summary = findings[0]
    ev = _ev(summary)
    assert [e.key for e in summary.evidence] == [
        "part", "devices_with_openssl", "devices_with_1x", "devices_with_3_0_to_3_4",
        "devices_with_3_5_or_later", "devices_only_3_5_or_later",
        "devices_with_unread_version", "devices_with_1x_located",
        "platform_1", "platform_2", "platform_3", "platform_4", "platform_5", "sets_complete",
    ]
    assert ev["devices_with_openssl"] == "474"
    assert ev["devices_with_1x"] == "80"
    assert ev["devices_with_3_0_to_3_4"] == "200"
    assert ev["devices_with_3_5_or_later"] == "220"
    # the 1.1.1|3.5.0 set is in both 1.x and 3.5+, so it is not "only" 3.5+
    assert ev["devices_only_3_5_or_later"] == "190"
    assert ev["devices_with_unread_version"] == "4"
    assert ev["platform_1"] == "Windows11: 420 with OpenSSL, 30 of them with 1.x"
    assert ev["platform_2"] == "Ubuntu: 54 with OpenSSL, 50 of them with 1.x"
    assert ev["platform_3"] == "none"
    assert ev["sets_complete"] == "yes"
    assert summary.title == (
        "OpenSSL: 80 of 474 devices hold a 1.x copy; 190 hold only 3.5 or later")


@pytest.mark.asyncio
async def test_libraries_located_and_rows_come_from_the_files_query():
    with respx.mock as router:
        _mock_q(router, {"openssl_sets": SETS, "openssl_files": FILES})
        findings = await _run(view="libraries")
    assert _ev(findings[0])["devices_with_1x_located"] == "61"
    rows = findings[1:]
    assert [r.title for r in rows] == [
        "OpenSSL 1.x copy in: program files/vendor tool",
        "OpenSSL 1.x copy in: windows/system32",
    ]
    assert [e.key for e in rows[0].evidence] == ["folder", "devices", "files"]
    assert _ev(rows[0]) == {"folder": "program files/vendor tool", "devices": "40", "files": "90"}
    assert rows[0].entity is None
    assert rows[0].finding_type.value == "posture" and rows[0].severity.value == "info"


@pytest.mark.asyncio
async def test_libraries_files_failure_leaves_summary_and_says_not_read():
    with respx.mock as router:
        _mock_q(router, {"openssl_sets": SETS, "openssl_files": 500})
        findings = await _run(view="libraries")
    assert len(findings) == 1
    assert _ev(findings[0])["devices_with_1x_located"] == "not read"
    assert _ev(findings[0])["devices_with_1x"] == "80"


@pytest.mark.asyncio
async def test_libraries_folders_that_become_the_same_text_merge():
    files = [
        {"Kind": "located", "Devices": 9, "Folder": "", "Files": 0},
        _folder("c:/users/ada.lovelace/tools", 3, 4),
        _folder("d:\\data\\users\\grace.hopper\\bin", 5, 6),
    ]
    with respx.mock as router:
        _mock_q(router, {"openssl_sets": SETS, "openssl_files": files})
        findings = await _run(view="libraries")
    rows = findings[1:]
    assert len(rows) == 2  # tools / bin are different texts
    files = [
        _folder("users\\ada.lovelace\\x", 3, 4),
        _folder("users/grace.hopper/x", 5, 6),
    ]
    with respx.mock as router:
        _mock_q(router, {"openssl_sets": SETS, "openssl_files": files})
        findings = await _run(view="libraries")
    rows = findings[1:]
    assert len(rows) == 1
    ev = _ev(rows[0])
    assert ev["folder"] == "user profile/x"
    assert ev["files"] == "10"
    assert ev["devices"] == "at least 5"


def test_safe_folder_never_returns_an_account_name():
    for raw in (r"c:\users\ada.lovelace\tools", "C:/Users/ada.lovelace/x",
                r"d:\data\users\ada.lovelace\openssl"):
        out = _safe_folder(raw)
        assert "ada.lovelace" not in out
        assert out.startswith("user profile/")
    for raw in ("c:\\users\\\\ada.lovelace\\x", "c:/users//ada.lovelace/x",
                "c:\\users\\ada.lovelace", "C:\\USERS\\\\\\ada.lovelace\\tools"):
        out = _safe_folder(raw)
        assert "ada.lovelace" not in out, raw
        assert out.startswith("user profile/"), raw
    assert _safe_folder("") == "path not classified"
    assert _safe_folder("program files/vendor tool") == "program files/vendor tool"
    assert _safe_folder("user profile/tools") == "user profile/tools"
    assert "ada.lovelace" not in _safe_folder(r"c:\users\ada.lovelace")


@pytest.mark.asyncio
async def test_libraries_rows_pass_through_safe_folder():
    files = [
        {"Kind": "located", "Devices": 2, "Folder": "", "Files": 0},
        _folder(r"c:\users\ada.lovelace\tools", 2, 2),
        _folder("", 1, 1),
    ]
    with respx.mock as router:
        _mock_q(router, {"openssl_sets": SETS, "openssl_files": files})
        findings = await _run(view="libraries")
    text = json.dumps([f.model_dump() for f in findings], default=str)
    assert "ada.lovelace" not in text
    assert "OpenSSL 1.x copy in: user profile/tools" in text
    assert "OpenSSL 1.x copy in: path not classified" in text


@pytest.mark.asyncio
async def test_libraries_cut_sets_read_at_least_and_rows_are_bounded():
    sets = [_set("Windows11", "1.1.1k", 1) for _ in range(_BOUND)]
    files = [{"Kind": "located", "Devices": 3, "Folder": "", "Files": 0}] + [
        _folder(f"program files/tool{i:02d}", 3, 3) for i in range(8)]
    with respx.mock as router:
        _mock_q(router, {"openssl_sets": sets, "openssl_files": files})
        findings = await _run(view="libraries", limit=3)
    ev = _ev(findings[0])
    assert ev["sets_complete"] == "no"
    assert ev["devices_with_1x"] == f"at least {_BOUND}"
    assert "at least" in findings[0].title
    assert len(findings) == 1 + 3 + 1
    assert "Showing 3 of 8" in findings[-1].title


@pytest.mark.asyncio
async def test_libraries_and_platforms_failures_are_findings():
    for view, query, table in (("libraries", "openssl_sets", "DeviceTvmSoftwareInventory"),
                               ("platforms", "platform_builds", "DeviceInfo")):
        with respx.mock as router:
            _mock_q(router, {query: 400})
            findings = await _run(view=view)
        assert len(findings) == 1
        assert findings[0].title == (
            f"Defender cryptography inventory: the {view} view could not be read")
        action = findings[0].recommended_action.summary
        assert table in action and "none found" in action and "nope" in action
        with respx.mock as router:
            _mock_q(router, {query: 403})
            findings = await _run(view=view)
        assert "ThreatHunting.Read.All" in json.dumps(findings[0].model_dump(), default=str)


def test_files_query_and_code_agree_on_what_is_1x():
    q = _QUERIES["openssl_files"]
    assert 'replace_regex(SoftwareVersion, @"^\\d+:", "")' in q
    assert "< 3" in q
    assert _openssl_class("1:2.9") == "old" and _openssl_class("3.0") == "mid"


def test_platform_class_table():
    for name in ("Windows10", "Windows10WVD", "WindowsServer2016", "WindowsServer2019",
                 "Windows7", "Windows8", "Windows8.1", "WindowsServer2008",
                 "WindowsServer2008R2", "WindowsServer2012", "WindowsServer2012R2",
                 "windows10", "WINDOWSSERVER2019"):
        assert _platform_class(name, "") == "no_tls13", name
    assert _platform_class("WindowsServer2022", "") == "tls13_no_hybrid"
    assert _platform_class("WindowsServer2025", "") == "hybrid_capable"
    for name in ("Windows11", "Windows11WVD", "windows11"):
        assert _platform_class(name, "26100") == "hybrid_capable"
        assert _platform_class(name, "27000") == "hybrid_capable"
        assert _platform_class(name, "26099") == "tls13_no_hybrid"
        assert _platform_class(name, "1") == "tls13_no_hybrid"
        assert _platform_class(name, "") == "not_classified"
        assert _platform_class(name, "0") == "not_classified"
        assert _platform_class(name, "abc") == "not_classified"
    assert _platform_class("Windows", "26100") == "not_classified"
    assert _platform_class("Linux", "") == "not_classified"
    assert _platform_class("macOS", "14") == "not_classified"


def _b(os_platform, build, devices, facing):
    return {"OSPlatform": os_platform, "Build": build, "Devices": devices,
            "InternetFacing": facing}


BUILDS = [
    _b("Windows11", "26100", 100, 4),
    _b("Windows11", "22631", "300", "10"),
    _b("Windows10", "19045", 50, 5),
    _b("WindowsServer2025", "26100", 8, 1),
    _b("WindowsServer2022", "20348", 20, 2),
    _b("Linux", "", 12, 3),
    _b("Windows11", "", 2, 0),
]


@pytest.mark.asyncio
async def test_platforms_summary_and_internet_facing_counts():
    with respx.mock as router:
        _mock_q(router, {"platform_builds": BUILDS})
        findings = await _run(view="platforms")
    summary = findings[0]
    ev = _ev(summary)
    assert [e.key for e in summary.evidence] == [
        "part", "scope", "devices_seen", "no_tls13", "tls13_no_hybrid", "hybrid_capable",
        "not_classified", "internet_facing_no_tls13", "internet_facing_tls13_no_hybrid",
        "internet_facing_hybrid_capable", "internet_facing_not_classified",
        "hybrid_note", "builds_complete",
    ]
    assert summary.title == (
        "Operating systems: 50 of 492 devices run a Windows build whose built-in TLS has "
        "no TLS 1.3; 108 run a build that supports hybrid key exchange once it is turned on")
    assert ev["scope"] == (
        "built-in Windows TLS by operating-system build; the latest record per device in "
        "the last seven days; applications that ship their own TLS library are not covered")
    assert ev["devices_seen"] == "492"
    assert ev["no_tls13"] == "50"
    assert ev["tls13_no_hybrid"] == "320"
    assert ev["hybrid_capable"] == "108"
    assert ev["not_classified"] == "14"
    assert ev["internet_facing_no_tls13"] == "5"
    assert ev["internet_facing_tls13_no_hybrid"] == "12"
    assert ev["internet_facing_hybrid_capable"] == "5"
    assert ev["internet_facing_not_classified"] == "3"
    assert ev["hybrid_note"] == (
        "hybrid groups are off by default and need a cumulative update this inventory "
        "does not check")
    assert ev["builds_complete"] == "yes"


@pytest.mark.asyncio
async def test_platforms_rows_name_the_class():
    with respx.mock as router:
        _mock_q(router, {"platform_builds": BUILDS})
        findings = await _run(view="platforms")
    rows = findings[1:]
    assert [r.title for r in rows] == [
        "Windows11 build 22631: TLS 1.3, no hybrid groups",
        "Windows11 build 26100: hybrid-capable",
        "Windows10 build 19045: no TLS 1.3",
        "WindowsServer2022 build 20348: TLS 1.3, no hybrid groups",
        "Linux build not reported: not classified",
        "WindowsServer2025 build 26100: hybrid-capable",
        "Windows11 build not reported: not classified",
    ]
    assert [e.key for e in rows[0].evidence] == [
        "platform", "build", "class", "devices", "internet_facing"]
    assert _ev(rows[0]) == {"platform": "Windows11", "build": "22631",
                            "class": "TLS 1.3, no hybrid groups", "devices": "300",
                            "internet_facing": "10"}
    assert rows[0].entity is None and rows[0].severity.value == "info"


@pytest.mark.asyncio
async def test_platforms_cut_reads_at_least_and_odd_rows_do_not_raise():
    rows = [_b("Windows10", str(i), 1, 0) for i in range(_BOUND)]
    rows[0] = {"OSPlatform": None, "Build": None, "Devices": "x", "InternetFacing": None}
    with respx.mock as router:
        _mock_q(router, {"platform_builds": rows})
        findings = await _run(view="platforms", limit=2)
    ev = _ev(findings[0])
    assert ev["builds_complete"] == "no"
    assert ev["no_tls13"] == f"at least {_BOUND - 1}"
    assert len(findings) == 1 + 2 + 1


# ---- final-review fixes ----

SECOND = {"certificates": ("cert_groups", GROUPS, "cert_totals"),
          "libraries": ("openssl_sets", SETS, "openssl_files")}


@pytest.mark.asyncio
@pytest.mark.parametrize("view", ["certificates", "libraries"])
async def test_transport_failure_on_the_second_query_keeps_the_summary(view):
    first, rows, second = SECOND[view]
    with respx.mock as router:
        _mock_q(router, {first: rows, second: httpx.ReadTimeout("timed out")})
        findings = await _run(view=view)
    ev = _ev(findings[0])
    assert ev["part"] == "summary"
    if view == "certificates":
        assert ev["devices_reporting"] == "not read"
        assert ev["certificate_records"] == "not read"
        assert ev["issued_weak"] == "12"
        assert _ev(findings[1])["devices"] == "not read"
    else:
        assert ev["devices_with_1x_located"] == "not read"
        assert ev["devices_with_1x"] == "80"
        assert len(findings) == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("view,first", [("certificates", "cert_groups"),
                                        ("libraries", "openssl_sets"),
                                        ("platforms", "platform_builds")])
async def test_transport_failure_on_the_first_query_is_raised(view, first):
    with respx.mock as router:
        _mock_q(router, {first: httpx.ReadTimeout("timed out")})
        with pytest.raises(httpx.ReadTimeout):
            await _run(view=view)


EMPTY_TITLES = {
    "certificates": ("cert_groups", "Certificates on Windows devices: no device reports "
                     "certificates to Defender Vulnerability Management; this is not "
                     "\"none found\""),
    "libraries": ("openssl_sets", "OpenSSL copies: no device reports OpenSSL in the "
                  "software inventory; this is not \"none found\""),
    "platforms": ("platform_builds", "Operating systems: no device reported in the last "
                  "seven days; this is not \"none found\""),
}
FULL = {"certificates": {"cert_groups": GROUPS}, "libraries": {"openssl_sets": SETS},
        "platforms": {"platform_builds": BUILDS}}


@pytest.mark.asyncio
@pytest.mark.parametrize("view", ["certificates", "libraries", "platforms"])
@pytest.mark.parametrize("answer", ["no rows", "no results key"])
async def test_empty_inventory_title_says_nothing_reports(view, answer):
    first, title = EMPTY_TITLES[view]
    with respx.mock as router:
        _mock_q(router, FULL[view])
        full = await _run(view=view)
    with respx.mock as router:
        _mock_q(router, {first: [] if answer == "no rows" else NO_RESULTS_KEY})
        findings = await _run(view=view)
    assert findings[0].title == title
    assert [e.key for e in findings[0].evidence] == [e.key for e in full[0].evidence]


@pytest.mark.asyncio
async def test_platforms_rows_with_zero_devices_read_as_nothing_reported():
    with respx.mock as router:
        _mock_q(router, {"platform_builds": [_b("Windows11", "26100", 0, 0)]})
        findings = await _run(view="platforms")
    assert findings[0].title == EMPTY_TITLES["platforms"][1]


def _more_cases():
    issuers = [_g(False, "sha256rsa", 2048, f"Corp Example CA {i:02d}", "to_2030", 1 + i)
               for i in range(6)]
    folders = [{"Kind": "located", "Devices": 3, "Folder": "", "Files": 0}] + [
        _folder(f"program files/tool{i:02d}", 3, 3) for i in range(6)]
    return [("certificates", {"cert_groups": issuers}),
            ("libraries", {"openssl_sets": SETS, "openssl_files": folders}),
            ("platforms", {"platform_builds": BUILDS})]


@pytest.mark.asyncio
@pytest.mark.parametrize("view,answers", _more_cases())
async def test_more_available_note_names_no_argument_the_tool_lacks(view, answers):
    import re

    from f0_defender_mcp import server

    with respx.mock as router:
        _mock_q(router, answers)
        findings = await _run(view=view, limit=2)
    note = findings[-1]
    assert _ev(note)["part"] == "note"
    text = f"{note.title} {note.recommended_action.summary}"
    tools = await server.mcp.list_tools()
    others = {p for t in tools for p in t.input_schema.get("properties", {})} - {"view", "limit"}
    words = set(re.findall(r"[A-Za-z_]+", text))
    assert not (words & others), words & others
    assert note.recommended_action.summary == (
        "Raise limit (max 100) for more rows; the counts are in the summary.")


@pytest.mark.parametrize("raw", [
    r"home\ada.lovelace", "home/ada.lovelace", r"HOME\\ada.lovelace", "home//ada.lovelace/",
    r"c:\home\ada.lovelace\tools", "/home/ada.lovelace/openssl/bin",
    r"documents and settings\ada.lovelace", "Documents and Settings/ada.lovelace/tools",
    r"c:\DOCUMENTS AND SETTINGS\\ada.lovelace\x", "documents and settings//ada.lovelace",
    r"users\ada.lovelace", "Users/ada.lovelace",
])
def test_safe_folder_recognises_every_profile_root(raw):
    out = _safe_folder(raw)
    assert "ada.lovelace" not in out.lower(), raw
    assert out.startswith("user profile/"), raw


def test_safe_folder_keeps_the_tail_after_any_profile_root():
    assert _safe_folder(r"home\ada.lovelace\tools") == "user profile/tools"
    assert _safe_folder("documents and settings/ada.lovelace/bin") == "user profile/bin"
    # a root is a whole segment: "chrome" is not "home"
    assert _safe_folder("programdata/chrome/bin") == "programdata/chrome/bin"


@pytest.mark.asyncio
async def test_rejected_query_bounds_the_platform_message():
    long = "x" * 5000
    with respx.mock as router:
        _mock_q(router, {"platform_builds": (400, long)})
        findings = await _run(view="platforms")
    action = findings[0].recommended_action.summary
    assert "x" * 300 + "…" in action
    assert "x" * 301 not in action
    assert len(action) < 1000
    assert "rejected" in action
    assert "licence" in action


@pytest.mark.asyncio
async def test_rejected_query_names_each_views_licence():
    actions = {}
    for view, query in (("certificates", "cert_groups"), ("libraries", "openssl_sets"),
                        ("platforms", "platform_builds")):
        with respx.mock as router:
            _mock_q(router, {query: 400})
            actions[view] = (await _run(view=view))[0].recommended_action.summary
    assert "Defender Vulnerability Management add-on" in actions["certificates"]
    assert "Defender for Servers Plan 2" in actions["certificates"]
    assert "core plan" in actions["libraries"]
    assert "comes with Defender Vulnerability Management" not in actions["libraries"]
    assert "Microsoft Defender for Endpoint" in actions["platforms"]
    for action in actions.values():
        assert "this is not \"none found\"" in action.lower()
