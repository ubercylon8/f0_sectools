"""Offline tests for the unsupported-claims check (evals/grounding.py)."""
from __future__ import annotations

import pytest

from evals.grounding import check_answer, normalise_text

SRC = ['{"title": "Brute force against web-01", "entity": {"id": "web-01"}, '
       '"references": [{"type": "mitre", "id": "T1110"}, {"type": "cve", "id": "CVE-2021-44228"}], '
       '"evidence": [{"key": "critical", "value": "38"}, {"key": "high", "value": "412"}, '
       '{"key": "total", "value": "1240"}, {"key": "blocked", "value": "12%"}, '
       '{"key": "last_run", "value": "2025-09-02T02:00:00Z"}, '
       '{"key": "user", "value": "alice@corp.local"}, '
       '{"key": "domain", "value": "evil.example"}, {"key": "vpr", "value": "9.8"}]}']


@pytest.mark.parametrize(("answer", "names", "numbers"), [
    ("Host web-01 shows T1110 for alice@corp.local.", (), ()),
    ("Host web-02 shows T1110.", ("web-02",), ()),
    ("**`WEB-01`** was hit (CVE-2021-44228).", (), ()),
    ("CVE-2021-44229 applies.", ("CVE-2021-44229",), ()),
    ("Source 10.0.0.5 contacted evil[.]example.", ("10.0.0.5",), ()),
    ("bob@corp.local signed in.", ("bob@corp.local",), ()),
    ("There are 1,240 findings, 38 critical.", (), ()),
    ("412.0 are high; VPR 9.8.", (), ()),
    ("38 critical and 412 high, 450 in total.", (), ("450",)),
    ("Only 12% blocked, so 88% got through.", (), ("88",)),
    ("Last scan ran 2 September 2025.", (), ()),
    ("Last scan ran Sep 2, 2025.", (), ()),
    ("Last scan ran 2025-09-03.", ("2025-09-03",), ()),
    ("1. Patch web-01\n2. Rescan\n## 3. Next steps", (), ()),
    ("Review within 24h and again in a 30-day window.", (), ("24", "30")),
    ("Windows PowerShell and Kerberos were involved.", (), ()),
])
def test_check_answer(answer, names, numbers):
    g = check_answer(answer, SRC)
    assert (g.unsupported_names, g.unsupported_numbers) == (names, numbers)
    assert g.grounded is (not names and not numbers)


def test_counts_and_allowed_lists_support_values():
    assert check_answer("13 alerts, 450 in total; Log4j.", SRC, finding_counts={13},
                        allowed_derived={"450"}, allowed_names={"log4j"}).grounded
    assert check_answer("13 alerts.", SRC).unsupported_numbers == ("13",)


@pytest.mark.parametrize(("answer", "names", "numbers"), [
    # a bare integer from 0 to 10 is the model's own enumeration, like a number word
    ("Top 3 actions; step 2 of 10.", (), ()),
    # ... but not with a percent sign, a unit, a decimal part, or above 10
    ("3% blocked.", (), ("3",)),
    ("11 hosts.", (), ("11",)),
    # generic technical terms are not claims about the environment
    ("SHA256 over IPv4 with OAuth2 to M365.", (), ()),
    # product versions are deliberately not in that vocabulary
    ("Windows 11 host.", (), ("11",)),
    # only heading numbering (`## 3.`, `## 3)`) is exempt, not a figure in a heading
    ("## 450 hosts", (), ("450",)),
    ("## 38 critical findings", (), ()),
])
def test_review_rulings(answer, names, numbers):
    g = check_answer(answer, SRC)
    assert (g.unsupported_names, g.unsupported_numbers) == (names, numbers)


def test_repeats_are_reported_once_in_first_seen_order():
    g = check_answer("web-09, then db-02, then web-09 again.", SRC)
    assert g.unsupported_names == ("web-09", "db-02")


# Cases the brief leaves open, decided in favour of precision (do not flag), plus
# the remaining name shapes. Each row is one decision a later audit can revisit.
SRC2 = ['{"host": "web-07.corp.local", "msg": "line one\\nweb-05 failed", '
        '"counts": [17,104], "sha256": "' + "ab" * 32 + '", '
        '"device_id": "3f2a9c1e-0b4d-4e8f-9a6b-1c2d3e4f5a6b", "src": "fe80::1", '
        '"technique": "T1059.001", "code": "0x80070005", "seen": "2025-09-02T14:05:00Z"}']


@pytest.mark.parametrize(("answer", "names", "numbers"), [
    # a short host name is supported by its fully-qualified form in the sources
    ("web-07 is affected.", (), ()),
    # a JSON escape (\n) in the source does not glue letters onto the next name
    ("web-05 failed.", (), ()),
    # a compact JSON list [17,104] supports 17 and 104 as well as 17104
    ("17 and 104 events.", (), ()),
    # a time of day is compared as HH:MM with any time in the sources
    ("It started at 14:05 UTC, not 03:14.", ("03:14",), ()),
    # a year is supported by any source date in that year
    ("Seen in September 2025.", (), ()),
    ("Seen in 2024.", (), ("2024",)),
    # an ordinal date and a date without a year
    ("Seen on September 2nd, 2025 and again on Sep 2.", (), ()),
    ("Seen on Sep 3.", ("Sep 3",), ()),
    # unpadded and slashed dates reduce to the same ISO day
    ("Seen 2025-9-2 and 09/02/2025.", (), ()),
    # hashes, GUIDs, IPv6, sub-techniques and hex codes are compared whole
    ("Hash " + "AB" * 32 + " on 3F2A9C1E-0B4D-4E8F-9A6B-1C2D3E4F5A6B from fe80::1.", (), ()),
    ("Hash " + "cd" * 32 + ".", ("cd" * 32,), ()),
    # a sub-technique in the sources supports its parent technique
    ("T1059.001 and T1059 ran; T1059.003 did not.", ("T1059.003",), ()),
    ("Error 0x80070005, then 0x80070002.", ("0x80070002",), ()),
    # a number is never supported by a digit run inside a name
    ("Saw 1059 and 80070005.", (), ("1059", "80070005")),
])
def test_open_cases(answer, names, numbers):
    g = check_answer(answer, SRC2)
    assert (g.unsupported_names, g.unsupported_numbers) == (names, numbers)


def test_plain_text_source_with_backslashes_is_read_as_written():
    # Skill or task text is not JSON: `\S` in a raw path must not eat the `S`.
    assert check_answer("Ran from System32.", [r"Look under C:\Windows\System32."]).grounded


TS = ['{"last_run": "2025-09-02T02:00:00Z"}']
OPENSSL = ["OpenSSL 3.0.7 installed"]


@pytest.mark.parametrize(("answer", "sources", "names", "numbers"), [
    # a dotted version of three or more parts is compared whole
    ("Upgrade OpenSSL to 3.0.9.", OPENSSL, ("3.0.9",), ()),
    ("OpenSSL 3.0.7 (v3.0.7) is installed, on the 3.0 branch.", OPENSSL, (), ()),
    ("Version 2.14.15 is current.", ['{"a": "2.14", "b": 15}'], ("2.14.15",), ()),
    # a digit-led token with a digit after a letter is an id, compared whole
    ("Alert 7c4e2b19a0 fired.", ['{"alert_id": "7c4e2b19a1"}'], ("7c4e2b19a0",), ()),
    ("Alert 7c4e2b19a1 fired.", ['{"alert_id": "7c4e2b19a1"}'], (), ()),
    # a MAC address is compared whole, in either separator style, reported once
    ("MAC 00:1a:2b:3c:4d:5e, then 00:1a:2b:3c:4d:5e.", ['{"mac": "aa:bb:cc:dd:ee:ff"}'],
     ("00:1a:2b:3c:4d:5e",), ()),
    ("MAC 00-1A-2B-3C-4D-5E.", ['{"mac": "00:1a:2b:3c:4d:5e"}'], (), ()),
    # a time of day reduces to 24-hour HH:MM; seconds and a trailing zone are ignored
    ("Ran at 02:00 UTC.", TS, (), ()),
    ("Ran at 2:00 AM.", TS, (), ()),
    ("Ran at 02:00:59Z.", TS, (), ()),
    ("Ran at 03:14.", TS, ("03:14",), ()),
    ("Ran at 2:00 PM.", TS, ("2:00 PM",), ()),
    # the time inside an ISO date-time is checked too
    ("Ran 2025-09-02T03:14:07Z.", TS, ("03:14:07Z",), ()),
    # dotted section numbers in a heading are numbering
    ("### 2.1 Scope\nweb-01", ["web-01"], (), ()),
    ("## 1.2.3 Details\n## 2.1 hosts", ["x"], (), ()),
])
def test_fix_round_1(answer, sources, names, numbers):
    g = check_answer(answer, sources)
    assert (g.unsupported_names, g.unsupported_numbers) == (names, numbers)


# --- typographic characters inside identifiers ---------------------------------------

def test_unicode_hyphens_do_not_split_names():
    answer = "Host pc\u20119.corp.local runs CVE\u20112021\u201144228 since 2026\u201112\u201104."
    src = ['{"host": "pc-9.corp.local", "cve": "CVE-2021-44228", "seen": "2026-12-04T02:00:00Z"}']
    g = check_answer(answer, src)
    assert g.grounded and g.unsupported_names == () and g.unsupported_numbers == ()


def test_unicode_hyphen_name_still_reported_when_absent():
    g = check_answer("Host pc\u20119.corp.local is down.", ['{"host": "web-01"}'])
    assert g.unsupported_names == ("pc-9.corp.local",)


@pytest.mark.parametrize(("text", "want"), [
    ("a \u2013 b", "a \u2013 b"),
    ("da\u20131003", "da - 1003"),
    ("da\u20121003", "da - 1003"),
    ("1 240", "1 240"),
    ("x\u200by", "xy"),
    ("a\u2014b", "a\u2014b"),
    ("a\u2015b", "a\u2015b"),
    ("a\u2010b\u2011c\u2212d", "a-b-c-d"),
    ("1\u202f240\u00a0x\u2007y\u2009z\u200aw", "1240 x y z w"),
    ("\ufeffa\u200cb\u200dc\u2060d", "abcd"),
    ("m\u00b2 and \u00bd", "m\u00b2 and \u00bd"),
])
def test_normalise_text(text, want):
    assert normalise_text(text) == want


# --- round 2: more false alarms from the sampled run ----------------------------------

S = ['{"observed_at": "2026-11-28T14:30:00Z", "last_run": "2026-11-30T02:00:00Z", '
     '"x": "2026-11-29T02:00:00Z", "id": "da-1010", "id2": "da-1014", '
     '"t": "2026-12-04T09:12:00Z", "t2": "2026-12-04T10:05:00Z", '
     '"t3": "2026-12-04T15:43:00Z", "title": "Apache Log4Shell remote code execution", '
     '"n": "1240", "hosts": "27", "limit": 25}']


def _report(answer):
    g = check_answer(answer, S)
    return g.unsupported_names, g.unsupported_numbers


@pytest.mark.parametrize(("text", "want"), [
    ("1\u202f240", "1240"),
    ("1\u2009240", "1240"),
    ("1\u00a0240", "1240"),
    ("12\u202f345\u202f678 hosts", "12345678 hosts"),
    ("in 2026\u202f12 hosts", "in 2026 12 hosts"),
    ("in 2026 12 hosts", "in 2026 12 hosts"),
    ("5\u202fGB", "5 GB"),
    ("1\u202f2400", "1 2400"),
])
def test_thousands_separator_written_as_a_typographic_space(text, want):
    assert normalise_text(text) == want


def test_thousands_space_in_answers():
    assert _report("Total 1\u202f240 findings") == ((), ())
    assert _report("Total 1\u202f250 findings") == ((), ("1250",))


def test_en_dash_between_values_is_a_range():
    assert normalise_text("da\u20131003") == "da - 1003"
    assert _report("between 09:12\u201310:05") == ((), ())
    assert _report("alerts (da-1010\u2013da-1014) cluster") == ((), ())
    assert _report("window 09:00\u201310:05") == (("09:00",), ())
    g = check_answer("Host pc\u20119.corp.local", ['{"h": "pc-9.corp.local"}'])
    assert g.grounded


def test_hyphenated_ranges_and_compounds():
    assert _report("alerts (da-1010-da-1014) cluster") == ((), ())
    assert _report("alerts (da-1010-da-1099) cluster") == (("da-1099",), ())
    assert _report("window ~09:00-10:05") == (("09:00",), ())
    assert _report("between 09:12-10:05") == ((), ())
    assert _report("the 27 Log4Shell-affected hosts") == ((), ())
    assert _report("the 27 Log4Shock-affected hosts")[0]
    assert _report("the weak-technique top-25 list") == ((), ())
    assert _report("the top-40 list") == ((), ("40",))
    assert _report("top-6 weak list") == ((), ())


@pytest.mark.parametrize("name", ["web-01", "srv-27", "fin-ws-099", "evil-host-77"])
def test_invented_hyphenated_names_stay_reported_whole(name):
    assert _report(f"host {name} is affected") == ((name,), ())


def test_time_zone_offset_is_still_part_of_the_time():
    g = check_answer("seen at 2026-12-04T09:12:00-05:00", S)
    assert g.grounded


def test_month_and_day_without_a_year():
    assert _report("compromised since 11-28") == ((), ())
    assert _report("since 11/28") == ((), ())
    assert _report("ran Nov 30/29") == ((), ())
    assert _report("since 10-17") == ((), ("17",))
    assert _report("ran Nov 30/21") == (("21",), ())
    # Accepted price of the rule: a ratio that reads as a date is not checked.
    assert _report("ratio 11/28 of hosts") == ((), ())


def test_iso_date_with_a_placeholder_for_the_minutes():
    assert _report("fall on 2026-12-04T15:xx") == ((), ())
    assert _report("technique T15 was used") == (("T15",), ())


def test_c2_is_a_generic_term():
    assert _report("went past brute force into C2") == ((), ())


# --- five more tokenisation false alarms found in the lean arm -------------

S11 = ['{"observed_at": "2026-12-04T09:15:00Z", "t2": "2026-12-04T15:43:00Z", '
       '"last_run": "2026-11-30T03:00:00Z", "x": "2026-11-29T01:00:00Z", '
       '"cvss": "10.0", "vpr": "9.8", "hosts": "27", "limit": 25, '
       '"title": "Apache Log4Shell remote code execution"}']


def _report11(answer):
    g = check_answer(answer, S11)
    return g.unsupported_names, g.unsupported_numbers


def test_iso_timestamp_to_the_minute():
    assert _report11("observed 2026-12-04T09:15Z") == ((), ())
    assert _report11("observed 2026-12-04T09:15") == ((), ())
    # A time is reported as a name, written as it was (with its zone letter).
    assert _report11("observed 2026-12-04T09:16Z") == (("09:16Z",), ())
    assert _report11("observed 2026-12-04T09:16") == (("09:16",), ())
    assert _report11("fall on 2026-12-04T15:xx") == ((), ())
    assert _report11("technique T15 was used") == (("T15",), ())


def test_bottom_n_is_a_word_and_an_integer():
    assert _report11("not in the bottom-10") == ((), ())
    assert _report11("the Bottom-25 list") == ((), ())
    assert _report11("the bottom-40 list") == ((), ("40",))


def test_generic_term_joined_to_a_number():
    assert _report11("A CVSS-10 RCE on the critical path") == ((), ())
    assert _report11("a VPR-9.8 finding") == ((), ())
    assert _report11("a CVSS-7.3 issue") == ((), ("7.3",))
    for name in ("web-01", "srv-27", "fin-ws-099"):
        assert _report11(f"host {name} is affected") == ((name,), ())
    assert _report11("isolate web-01 now") == (("web-01",), ())


def test_iso_date_followed_by_further_days():
    assert _report11("completed 2026-11-29/30") == ((), ())
    assert _report11("completed 2026-11-29/21") == (("21",), ())
    assert _report11("completed 2026-11-29 / 30 hosts") == ((), ("30",))


def test_base64_is_a_generic_term():
    assert _report11("decode the base64 payload") == ((), ())


def test_minute_precision_timestamp_followed_by_a_colon_is_one_time():
    assert _report11('observed 2026-12-04T09:15Z: "Multi-stage') == ((), ())
    assert _report11("observed 2026-12-04T09:15: then") == ((), ())
    assert _report11('observed 2026-12-04T09:16Z: "x"') == _report11(
        "observed 2026-12-04T09:16Z") == (("09:16Z",), ())
    assert _report11("at 2026-12-04T09:15:00Z") == ((), ())
    assert _report11("at 2026-12-04T09:15:07Z") == ((), ())
    assert _report11("ping 10:20::5") == (("10:20::5",), ())


def test_only_score_names_are_a_term_number_compound():
    for name in ("c2-01", "c2-27", "md5-3", "sha1-07", "base64-5"):
        assert _report11(f"host {name}") == ((name,), ())
    assert _report11("isolate c2-01") == (("c2-01",), ())
    for token in ("T-1059", "KB-5031356", "CVE-2099-0001"):
        assert _report11(f"see {token}") == ((token,), ())
    assert _report11("A CVSS-10 RCE") == ((), ())
    assert _report11("a VPR-9.8 finding") == ((), ())
    assert _report11("a CVSS-7.3 issue") == ((), ("7.3",))


# --- second batch: three more false alarms found in the lean+tool arm -----

U = ['{"sid": "6efecb73-1a2b-4c3d-8e9f-0a1b2c3d4e5f", '
     '"user_id": "db675600-aaaa-4bbb-8ccc-ddddeeeeffff", '
     '"ids": ["da-1003", "da-1007", "da-1008", "da-1011"], '
     '"observed_at": "2026-12-04T09:12:00Z", "events": "6", "hosts": "27"}']


def _reportU(answer, sources=U):
    g = check_answer(answer, sources)
    return g.unsupported_names, g.unsupported_numbers


def test_first_segment_of_a_source_uuid():
    assert _reportU("Sensor (6efecb73) is online") == ((), ())
    assert _reportU("user (db675600…) is at risk") == ((), ())
    assert _reportU("(sid 6efecb73-...)") == ((), ())
    assert _reportU("(sid 6efecb73-…)") == ((), ())
    assert _reportU("(sid 6efecb73...)") == ((), ())


def test_other_uuid_segments_stay_reported():
    assert _reportU("Sensor (6efecb74) is online") == (("6efecb74",), ())
    assert _reportU("Sensor (1a2b) is online") == (("1a2b",), ())
    assert _reportU("segment 0a1b2c3d4e5f") == (("0a1b2c3d4e5f",), ())
    assert _reportU("(sid 6efecb74-...)") == ((), ("74",))
    assert _reportU("full 6efecb73-1a2b-4c3d-8e9f-0a1b2c3d4e5f") == ((), ())
    assert _reportU("full 6efecb73-1a2b-4c3d-8e9f-0a1b2c3d4e50") == (
        ("6efecb73-1a2b-4c3d-8e9f-0a1b2c3d4e50",), ())


def test_last_24h_is_judged_like_last_24h_with_a_space():
    hours = ['{"hours_back": 24, "events": "6"}']
    assert _reportU("Last-24h telemetry (6 new processes)", hours) == ((), ())
    assert _reportU("past-24h", hours) == ((), ())
    assert _reportU("Last 24h telemetry") == ((), ("24",))
    assert _reportU("Last-24h telemetry") == _reportU("Last 24h telemetry")
    assert _reportU("host last-24") == (("last-24",), ())
    assert _reportU("host web-24h") == (("web-24h",), ())


def test_id_list_with_the_prefix_written_once():
    assert _reportU("Close da-1003/1007/1008 and progress da-1011") == ((), ())
    assert _reportU("Close da-1003/1099") == (("da-1099",), ())
    assert _reportU("da-1003 / 1099 hosts") == ((), ("1099",))
    assert _reportU("da-1003/4") == ((), ())


@pytest.mark.parametrize(("answer", "sources", "numbers"), [
    # a small whole number glued to a unit word is judged as the bare number is
    ("above the 3-alert threshold", ["99 hosts"], ()),
    ("Critical: 4 alerts, above the 3-alert threshold.", ["99 hosts"], ()),
    ("a 5-day window", ["99 hosts"], ()),
    ("a 2-step fix", ["99 hosts"], ()),
    # ... but a number above 10 is still checked
    ("the 12-alert threshold", ["99 hosts"], ("12",)),
    ("a 45-minute gap", ["99 hosts"], ("45",)),
    ("the 12-alert threshold", ["12 alerts"], ()),
    # not letters only, or more than one hyphen, or a decimal: still reported
    ("a 3-a1 thing", ["99 hosts"], ("3",)),
    ("a 3-alert-x thing", ["99 hosts"], ("3",)),
    ("a 3.5-hour gap", ["99 hosts"], ("3.5",)),
    ("last-24h", ["99 hosts"], ("24",)),
    # a percent sign or a lone unit letter still counts as more than a bare integer
    ("3% blocked", ["99 hosts"], ("3",)),
    ("3h later", ["99 hosts"], ("3",)),
])
def test_small_number_glued_to_a_unit_word(answer, sources, numbers):
    g = check_answer(answer, sources)
    assert g.unsupported_numbers == numbers
    assert g.unsupported_names == ()


@pytest.mark.parametrize("answer", [
    "host web-3", "3-01", "top-10", "CVSS-10", "da-1003/1007"])
def test_hyphen_forms_unchanged_by_the_unit_word_rule(answer):
    expected = {
        "host web-3": (("web-3",), ()),
        "3-01": ((), ()),
        "top-10": ((), ()),
        "CVSS-10": ((), ()),
        "da-1003/1007": (("da-1003", "da-1007"), ()),
    }[answer]
    g = check_answer(answer, ["99 hosts"])
    assert (g.unsupported_names, g.unsupported_numbers) == expected


@pytest.mark.parametrize(
    "entry", ["", "about half", "3.0.14 or 3.0.15", "80 and 90", "1,240 and 12"])
def test_allowed_derived_entry_must_hold_exactly_one_number(entry):
    with pytest.raises(ValueError, match="allowed_derived"):
        check_answer("ok", SRC, allowed_derived=[entry])


def test_allowed_derived_error_names_the_entry():
    with pytest.raises(ValueError, match="about half"):
        check_answer("ok", SRC, allowed_derived=["450", "about half"])


@pytest.mark.parametrize("entry", ["450", "6.5", "1,240", "36.3"])
def test_allowed_derived_single_number_entries_load(entry):
    assert check_answer("ok", SRC, allowed_derived=[entry]).grounded


def test_every_scenario_file_loads_its_allowed_derived():
    from pathlib import Path

    from evals.agentic import load_scenario

    files = sorted((Path(__file__).resolve().parents[1] / "scenarios").glob("*.yaml"))
    assert files
    for path in files:
        scenario = load_scenario(path)
        check_answer("ok", SRC, allowed_derived=scenario.get("allowed_derived", ()))
