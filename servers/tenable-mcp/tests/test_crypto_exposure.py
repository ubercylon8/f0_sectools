"""get_cryptography_exposure: fresh hosts per weak-cryptography plugin list (fake client)."""
from __future__ import annotations

import re
from datetime import UTC, datetime

import pytest
from f0_tenable_mcp import crypto, tools
from f0_tenable_mcp.client import TenableError

NOW = datetime(2026, 12, 1, tzinfo=UTC)
FRESH = "2026-11-28T08:15:00.000Z"
OLD = "2026-01-05T08:15:00Z"

P10, P11, P12, P13, PRSA, PHASH, PSSH = (
    "104743", "157288", "136318", "138330", "69551", "35291", "153953")


def asset(i, last=FRESH, **extra):
    a = {"id": f"00000000-0000-4000-8000-{i:012d}", "hostname": f"srv-{i:02d}.corp.example",
         "ipv4": f"192.0.2.{i % 250}", "last_seen": last}
    if last is None:
        del a["last_seen"]
    a.update(extra)
    return a


def payload(assets, state="active", severity=2, text="plugin text"):
    return {"outputs": [{"plugin_output": text, "states": [
        {"name": state, "results": [
            {"port": 443, "transport_protocol": "tcp", "severity": severity,
             "assets": assets}]}]}]}


class Fake:
    def __init__(self, answers=None):
        self.answers = answers or {}
        self.calls: list[str] = []

    async def get(self, path, params=None):
        self.calls.append(path)
        answer = self.answers.get(path.split("/")[3], payload([]))
        if isinstance(answer, Exception):
            raise answer
        return answer


def ev(finding):
    return {e.key: e.value for e in finding.evidence}


async def run(answers=None, **kw):
    return await crypto.get_cryptography_exposure(Fake(answers), now=NOW, **kw)


def test_first_text():
    assert tools.first_text("a.corp.example") == "a.corp.example"
    assert tools.first_text(["a.corp.example", "b"]) == "a.corp.example"
    assert tools.first_text([]) == ""
    assert tools.first_text(None) == ""
    assert tools.first_text(5) == ""
    assert tools.first_text({"a": 1}) == ""


@pytest.mark.asyncio
async def test_fresh_hosts_are_counted_per_check():
    out = await run({
        P10: payload([asset(1), asset(2)]),
        P11: payload([asset(2)]),
        P12: payload([asset(1), asset(2), asset(3)]),
        P13: payload([asset(3)]),
    })
    s = out[0]
    e = ev(s)
    assert e["part"] == "summary"
    assert list(e)[:5] == ["part", "hosts_with_tls", "check_1", "check_2", "check_3"]
    assert e["check_1"] == "TLS 1.0 offered: 2"
    assert e["check_2"] == "TLS 1.1 offered: 1"
    assert e["check_3"] == "TLS 1.2 offered: 3"
    assert e["check_4"] == "TLS 1.3 offered: 1"
    assert e["check_5"] == "Certificate chain with an RSA key under 2048 bits: 0"
    assert e["check_7"] == "SSH weak key-exchange algorithms: 0"
    assert e["hosts_with_tls"] == "3"
    assert e["tls12_without_tls13"] == "2"
    assert e["hosts_with_any_weak"] == "2"
    assert e["max_age_days"] == "30"
    assert "checks_not_read" not in e and "lists_cut" not in e
    assert s.title == ("Cryptography exposure: 2 hosts fail a weak-cryptography check; "
                       "2 of 3 TLS hosts offer TLS 1.2 without 1.3")
    keys = list(e)
    assert keys.index("tls12_without_tls13") == keys.index("check_7") + 1
    assert keys[-4:] == ["hosts_with_any_weak", "stale_hosts_left_out",
                         "hosts_with_no_last_seen", "max_age_days"]


@pytest.mark.asyncio
async def test_host_stale_on_tls13_counts_as_tls12_without_tls13():
    out = await run({P12: payload([asset(1)]), P13: payload([asset(1, last=OLD)])})
    e = ev(out[0])
    assert e["tls12_without_tls13"] == "1"
    assert e["hosts_with_tls"] == "1"
    assert e["check_4"] == "TLS 1.3 offered: 0"


@pytest.mark.asyncio
async def test_host_stale_everywhere_is_left_out_and_counted():
    out = await run({P10: payload([asset(1, last=OLD)])})
    e = ev(out[0])
    assert e["check_1"] == "TLS 1.0 offered: 0"
    assert e["hosts_with_tls"] == "0"
    assert e["hosts_with_any_weak"] == "0"
    assert e["stale_hosts_left_out"] == "1"
    assert len(out) == 1


@pytest.mark.asyncio
async def test_host_with_no_readable_date_is_counted_apart():
    out = await run({
        P10: payload([asset(1, last=None), asset(2, last="not a date"),
                      asset(3, last=12345)]),
    })
    e = ev(out[0])
    assert e["hosts_with_no_last_seen"] == "3"
    assert e["stale_hosts_left_out"] == "0"
    assert e["check_1"] == "TLS 1.0 offered: 0"
    assert len(out) == 1


@pytest.mark.asyncio
async def test_same_host_on_two_ports_counts_once_with_its_latest_date():
    a_old = asset(1, last=OLD)
    a_new = asset(1, last="2026-11-30T10:00:00Z")
    body = {"outputs": [{"states": [
        {"name": "active", "results": [
            {"port": 443, "severity": 2, "assets": [a_old]},
            {"port": 8443, "severity": 2, "assets": [a_new]}]},
        {"name": "new", "results": [{"port": 993, "severity": 2, "assets": [a_old]}]},
    ]}]}
    out = await run({P10: body})
    assert ev(out[0])["check_1"] == "TLS 1.0 offered: 1"
    rows = out[1:]
    assert len(rows) == 1
    assert ev(rows[0])["last_seen"] == "2026-11-30T10:00:00Z"


@pytest.mark.asyncio
async def test_fixed_state_is_skipped():
    out = await run({P10: payload([asset(1)], state="fixed")})
    e = ev(out[0])
    assert e["check_1"] == "TLS 1.0 offered: 0"
    assert e["stale_hosts_left_out"] == "0"
    assert e["hosts_with_no_last_seen"] == "0"


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [500, 404, 429])
async def test_one_unread_list_reads_not_read_and_stops_the_comparisons(status):
    out = await run({
        P10: payload([asset(1)]),
        P12: TenableError(status, "nope"),
        P13: payload([asset(2)]),
    })
    e = ev(out[0])
    assert e["check_3"] == "TLS 1.2 offered: not read"
    assert e["check_1"] == "TLS 1.0 offered: 1"
    assert e["tls12_without_tls13"] == "not computed: the TLS 1.2 offered list is not read"
    assert e["hosts_with_tls"] == "not computed: the TLS 1.2 offered list is not read"
    assert e["hosts_with_any_weak"] == "1"
    assert e["checks_not_read"] == "TLS 1.2 offered"
    assert "lists_cut" not in e
    assert out[0].title == ("Cryptography exposure: some counts not computed "
                            "(1 of 7 lists not read or cut); see the evidence")
    row = out[1]
    assert ev(row)["offers_tls13"] == "no"


@pytest.mark.asyncio
async def test_unread_tls13_list_reads_not_read_on_rows():
    out = await run({P10: payload([asset(1)]), P13: TenableError(500, "x")})
    assert ev(out[1])["offers_tls13"] == "not read"


@pytest.mark.asyncio
async def test_cut_list_reads_at_least_and_stops_the_comparisons():
    many = [asset(i) for i in range(5000)]
    out = await run({P10: payload(many), P12: payload([asset(1)]), P13: payload([])})
    e = ev(out[0])
    assert e["check_1"] == "TLS 1.0 offered: at least 5000"
    assert e["hosts_with_any_weak"] == "not computed: the TLS 1.0 offered list is cut"
    assert e["hosts_with_tls"] == "not computed: the TLS 1.0 offered list is cut"
    assert e["tls12_without_tls13"] == "1"
    assert e["lists_cut"] == "TLS 1.0 offered"
    assert "checks_not_read" not in e
    assert len(out) <= 1 + 25 + 1


@pytest.mark.asyncio
async def test_authentication_failure_is_the_whole_result():
    tio = Fake({P10: TenableError(401, "bad keys")})
    out = await crypto.get_cryptography_exposure(tio, now=NOW)
    assert len(out) == 1
    assert "authentication failed" in out[0].title
    assert "Tenable cryptography exposure" in out[0].title
    assert len(tio.calls) == 1


@pytest.mark.asyncio
async def test_all_lists_failing_raises():
    answers = {p: TenableError(500, "boom")
               for p in (P10, P11, P12, P13, PRSA, PHASH, PSSH)}
    with pytest.raises(TenableError):
        await run(answers)


@pytest.mark.asyncio
async def test_rows_are_ordered_by_weak_checks_and_bounded():
    h1 = asset(1, hostname="zeta.corp.example")
    h2 = asset(2, hostname="alpha.corp.example")
    h3 = asset(3, hostname="mid.corp.example")
    h4 = asset(4)
    del h4["hostname"]
    h4["fqdn"] = ["list-04.corp.example"]
    out = await run({
        P10: payload([h1, h2, h3, h4]),
        P11: payload([h1, h2, h3]),
        PHASH: payload([h3]),
    }, limit=3)
    rows = [f for f in out[1:] if f.entity.kind.value == "host"]
    names = [r.entity.name for r in rows]
    assert names == ["mid.corp.example", "alpha.corp.example", "zeta.corp.example"]
    assert rows[0].title == "mid.corp.example: 3 weak-cryptography checks"
    assert ev(rows[0])["weak_checks"] == (
        "TLS 1.0 offered; TLS 1.1 offered; Certificate signed with a weak hash")
    assert rows[0].finding_type.value == "misconfig"
    assert rows[0].entity.kind.value == "host"
    assert out[-1].title.startswith("Showing 3 of 4")
    full = await run({P10: payload([h4])})
    assert full[1].entity.name == "list-04.corp.example"


@pytest.mark.asyncio
async def test_row_severity_is_tenables_highest_for_the_host():
    out = await run({
        P10: payload([asset(1)], severity=2),
        P11: payload([asset(1)], severity=4),
        P12: payload([asset(1)], severity=4),  # not a weak check: ignored
        PHASH: payload([asset(2)], severity="abc"),
    })
    rows = {f.entity.id[-2:]: f for f in out[1:]}
    assert rows["01"].severity.value == "critical"
    assert rows["02"].severity.value == "info"


@pytest.mark.asyncio
async def test_plugin_output_text_is_never_returned():
    secret = "SECRET-BANNER-9f3a user=jdoe path=C:\\Users\\jdoe\\key.pem"
    out = await run({p: payload([asset(1)], text=secret)
                     for p in (P10, P11, P12, P13, PRSA, PHASH, PSSH)})
    blob = " ".join(f.model_dump_json() for f in out)
    assert "SECRET-BANNER" not in blob
    assert "jdoe" not in blob


@pytest.mark.asyncio
@pytest.mark.parametrize("given,expected", [(0, "1"), (9999, "365"), (7, "7")])
async def test_max_age_days_is_clamped(given, expected):
    out = await run(max_age_days=given)
    assert ev(out[0])["max_age_days"] == expected


@pytest.mark.asyncio
async def test_max_age_days_decides_freshness():
    recent = asset(1, last="2026-11-20T00:00:00Z")  # 11 days old
    assert ev((await run({P10: payload([recent])}, max_age_days=7))[0])[
        "check_1"] == "TLS 1.0 offered: 0"
    assert ev((await run({P10: payload([recent])}, max_age_days=14))[0])[
        "check_1"] == "TLS 1.0 offered: 1"


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [
    {"outputs": [{"states": {"name": "active"}}]},
    {"outputs": [{"states": [{"name": "active", "results": "x"}]}]},
    {"outputs": [{"states": [{"results": [{"assets": "x"}]}]}]},
    {"outputs": [{"states": [{"results": [{"assets": [None, 5, "x", {"id": 7}]}]}]}]},
    {"outputs": [None, 5, "x"]},
    {"outputs": []},
])
async def test_wrong_typed_levels_degrade_to_no_hosts(body):
    # Below a readable `outputs` list, a wrong-typed level is skipped. A body whose top
    # level is the wrong shape is not read (test_wrong_shaped_body_is_not_read).
    out = await run({p: body for p in (P10, P11, P12, P13, PRSA, PHASH, PSSH)})
    e = ev(out[0])
    assert e["hosts_with_any_weak"] == "0"
    assert e["check_1"] == "TLS 1.0 offered: 0"
    assert "checks_not_read" not in e
    assert len(out) == 1


WRONG_SHAPED = [{}, None, [], "text", {"error": "something went wrong"}, {"outputs": None},
                {"outputs": "a string"}, ["not", "a", "dict"], {"outputs": {"states": []}}]


@pytest.mark.asyncio
@pytest.mark.parametrize("body", WRONG_SHAPED)
async def test_wrong_shaped_body_is_not_read(body):
    out = await run({P10: body, P12: payload([asset(1)]), P13: payload([])})
    e = ev(out[0])
    assert e["check_1"] == "TLS 1.0 offered: not read"
    assert e["checks_not_read"] == "TLS 1.0 offered"
    assert e["hosts_with_tls"] == "not computed: the TLS 1.0 offered list is not read"
    assert e["hosts_with_any_weak"] == "not computed: the TLS 1.0 offered list is not read"
    assert e["tls12_without_tls13"] == "1"
    assert e["check_3"] == "TLS 1.2 offered: 1"


@pytest.mark.asyncio
async def test_empty_outputs_list_is_a_read_list_with_no_hosts():
    out = await run({P10: {"outputs": []}})
    e = ev(out[0])
    assert e["check_1"] == "TLS 1.0 offered: 0"
    assert "checks_not_read" not in e
    assert e["hosts_with_any_weak"] == "0"


@pytest.mark.asyncio
@pytest.mark.parametrize("body", WRONG_SHAPED)
async def test_all_seven_wrong_shaped_return_a_summary_not_an_exception(body):
    out = await run({p: body for p in (P10, P11, P12, P13, PRSA, PHASH, PSSH)})
    assert len(out) == 1
    e = ev(out[0])
    for i in range(1, 8):
        assert e[f"check_{i}"].endswith(": not read")
    for key in ("hosts_with_tls", "tls12_without_tls13", "hosts_with_any_weak"):
        assert e[key].startswith("not computed: "), key
    assert e["checks_not_read"].count(";") == 6
    assert out[0].title == ("Cryptography exposure: some counts not computed "
                            "(7 of 7 lists not read or cut); see the evidence")


@pytest.mark.asyncio
async def test_cut_list_with_stale_hosts_reads_at_least_the_fresh_count():
    many = [asset(i, last=OLD) for i in range(4000)] + [asset(i) for i in range(4000, 5000)]
    out = await run({P10: payload(many)})
    e = ev(out[0])
    assert e["check_1"] == "TLS 1.0 offered: at least 1000"
    assert e["lists_cut"] == "TLS 1.0 offered"


@pytest.mark.asyncio
async def test_list_is_cut_by_raw_entries_before_de_duplication():
    hosts = [asset(i) for i in range(2500)]
    body = {"outputs": [{"states": [{"name": "active", "results": [
        {"port": 443, "severity": 2, "assets": hosts},
        {"port": 8443, "severity": 2, "assets": hosts}]}]}]}
    out = await run({P10: body})
    e = ev(out[0])
    assert e["check_1"] == "TLS 1.0 offered: at least 2500"
    assert e["lists_cut"] == "TLS 1.0 offered"
    assert e["hosts_with_any_weak"] == "not computed: the TLS 1.0 offered list is cut"


@pytest.mark.asyncio
async def test_fixed_entries_count_toward_the_cut():
    hosts = [asset(i) for i in range(2500)]
    body = {"outputs": [{"states": [
        {"name": "active", "results": [{"port": 443, "severity": 2, "assets": hosts}]},
        {"name": "fixed", "results": [{"port": 443, "severity": 2, "assets": hosts}]}]}]}
    e = ev((await run({P10: body}))[0])
    assert e["check_1"] == "TLS 1.0 offered: at least 2500"
    assert e["lists_cut"] == "TLS 1.0 offered"


@pytest.mark.asyncio
async def test_list_is_cut_by_the_number_of_outputs():
    body = {"outputs": [{"states": []} for _ in range(5000)]}
    e = ev((await run({P10: body}))[0])
    assert e["check_1"] == "TLS 1.0 offered: at least 0"
    assert e["lists_cut"] == "TLS 1.0 offered"


@pytest.mark.asyncio
async def test_title_when_lists_are_cut_and_unread():
    many = [asset(i) for i in range(5000)]
    out = await run({P10: payload(many), P11: TenableError(500, "x")})
    assert out[0].title == ("Cryptography exposure: some counts not computed "
                            "(2 of 7 lists not read or cut); see the evidence")


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["FIXED", " Fixed ", "fixed"])
async def test_fixed_state_is_skipped_in_any_case(name):
    e = ev((await run({P10: payload([asset(1)], state=name)}))[0])
    assert e["check_1"] == "TLS 1.0 offered: 0"
    assert e["hosts_with_no_last_seen"] == "0"


@pytest.mark.asyncio
async def test_more_available_note_names_no_argument_the_tool_lacks():
    from f0_tenable_mcp import server

    hosts = [asset(i) for i in range(1, 6)]
    out = await run({P10: payload(hosts)}, limit=2)
    note = out[-1]
    assert ev(note)["part"] == "note"
    text = f"{note.title} {note.recommended_action.summary}"
    tools_ = await server.mcp.list_tools()
    own = {"max_age_days", "limit"}
    others = {p for t in tools_ for p in t.input_schema.get("properties", {})} - own
    words = set(re.findall(r"[A-Za-z_]+", text))
    assert not (words & others), words & others
    assert note.recommended_action.summary == (
        "Raise limit (max 100) for more rows; the counts are in the summary.")


@pytest.mark.asyncio
async def test_hosts_with_list_shaped_fields_and_uuid_only_keep_working():
    a = {"uuid": "00000000-0000-4000-8000-0000000000aa", "fqdn": ["old.corp.example"],
         "ipv4": ["198.51.100.4"], "last_seen": FRESH}
    out = await run({P10: payload([a])})
    assert out[1].entity.id == "00000000-0000-4000-8000-0000000000aa"
    assert out[1].entity.name == "old.corp.example"


@pytest.mark.asyncio
async def test_server_registers_get_cryptography_exposure():
    from f0_tenable_mcp import server

    registered = {t.name: t for t in await server.mcp.list_tools()}
    tool = registered["get_cryptography_exposure"]
    assert set(tool.input_schema["properties"]) == {"max_age_days", "limit"}
