"""Contract tests for the ProjectAchilles tools.

Tools take a thin async client; tests pass a fake client (no HTTP / network).
Real field names are validated by the live smoke test.
"""
from __future__ import annotations

import pytest
from f0_projectachilles_mcp import tools
from f0_projectachilles_mcp.client import ProjectAchillesError


class FakeClient:
    """Fake async client: canned responses by path prefix, or a configured error."""

    def __init__(self, responses=None, raise_on=None):
        self._responses = responses or {}
        self._raise = raise_on or {}
        self.calls: list[tuple[str, dict]] = []

    async def get(self, path, params=None):
        self.calls.append((path, params or {}))
        for p, err in self._raise.items():
            if path.startswith(p):
                raise err
        for p, resp in self._responses.items():
            if path.startswith(p):
                return resp
        return {}


@pytest.mark.asyncio
async def test_get_defense_score_maps():
    pa = FakeClient(responses={"/analytics/defense-score": {
        "score": 35, "protectedCount": 35, "detectedCount": 10,
        "unprotectedCount": 55, "totalExecutions": 100}})
    findings = await tools.get_defense_score(pa)
    assert findings[0].finding_type.value == "posture"
    assert findings[0].severity.value == "high"  # low score -> high risk
    assert "35" in findings[0].title
    assert findings[0].evidence[0].key == "headline"
    assert findings[0].evidence[0].value == "35% blocked"


@pytest.mark.asyncio
async def test_get_defense_score_requests_any_stage_scoring():
    # The PA dashboard is locked to scoringMode=any-stage (bundle-grouped
    # scoring, aggregation-based totals). Without it the API falls back to
    # legacy per-execution scoring whose total caps at 10k -> inflated score.
    pa = FakeClient(responses={"/analytics/defense-score": {"score": 52.1}})
    await tools.get_defense_score(pa)
    path, params = pa.calls[0]
    assert params["scoringMode"] == "any-stage"


@pytest.mark.asyncio
async def test_get_defense_score_trend_requests_any_stage_scoring():
    pa = FakeClient(responses={"/analytics/defense-score/trend": [
        {"score": 50}, {"score": 55}]})
    await tools.get_defense_score_trend(pa)
    path, params = pa.calls[0]
    assert params["scoringMode"] == "any-stage"


@pytest.mark.asyncio
async def test_snapshot_reports_an_interval_it_cannot_honour():
    # granite4:tiny sets interval="hour" and leaves over_time false (3/3),
    # asking for a trend and receiving a snapshot. The snapshot must SAY the
    # interval was dropped rather than answer a different question in silence.
    pa = FakeClient(responses={"/analytics/defense-score": {"score": 52.1}})
    findings = await tools.get_defense_score(pa, interval="hour")
    assert len(findings) == 2
    assert "ignored" in findings[0].title
    assert "over_time=true" in findings[0].recommended_action.summary
    # The score itself is still returned — this warns, it does not withhold.
    assert "52.1" in findings[1].title


@pytest.mark.asyncio
async def test_snapshot_is_silent_when_the_interval_is_moot():
    # No interval, or the default one, means nothing was asked for and dropped.
    pa = FakeClient(responses={"/analytics/defense-score": {"score": 52.1}})
    for interval in ("", "day", "DAY", "  "):
        findings = await tools.get_defense_score(pa, interval=interval)
        assert len(findings) == 1, f"unexpected note for interval={interval!r}"


@pytest.mark.asyncio
async def test_trend_rejects_an_unknown_interval_before_calling_the_api():
    pa = FakeClient(responses={"/analytics/defense-score/trend": [{"score": 50}]})
    findings = await tools.get_defense_score_trend(pa, interval="hourly")
    assert "Unsupported interval" in findings[0].title
    assert pa.calls == [], "an unknown interval must not reach the API"


@pytest.mark.asyncio
async def test_trend_normalises_interval_case():
    pa = FakeClient(responses={"/analytics/defense-score/trend": [
        {"score": 50}, {"score": 55}]})
    await tools.get_defense_score_trend(pa, interval="HOUR")
    assert pa.calls[0][1]["interval"] == "hour"


@pytest.mark.asyncio
async def test_get_defense_score_surfaces_risk_adjusted_fields():
    # Dashboard triple: score (risk-adjusted), rawScore (before exclusions),
    # realScore (blocked-only), riskAcceptedCount (excluded executions).
    pa = FakeClient(responses={"/analytics/defense-score": {
        "score": 52.1, "rawScore": 51.8, "realScore": 52.0,
        "riskAcceptedCount": 83, "protectedCount": 80, "detectedCount": 10,
        "unprotectedCount": 82, "totalExecutions": 172}})
    findings = await tools.get_defense_score(pa)
    assert "52" in findings[0].title
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["tests_risk_accepted"] == "83"
    assert ev["score_before_exclusions"] == "51.8%"
    assert ev["score_blocked_only"] == "52.0%"


@pytest.mark.asyncio
async def test_get_defense_score_evidence_keys_name_the_counted_noun():
    # Bare keys ("total", "protected") let a small model confabulate the noun —
    # it rendered `total` (=totalExecutions) as "Total HOSTS tested". Keys must
    # say what is counted: test executions / results, not hosts.
    pa = FakeClient(responses={"/analytics/defense-score": {
        "score": 50, "protectedCount": 80, "detectedCount": 10,
        "unprotectedCount": 82, "totalExecutions": 172, "riskAcceptedCount": 5}})
    findings = await tools.get_defense_score(pa)
    keys = {e.key for e in findings[0].evidence}
    assert {"total_tests", "tests_protected", "tests_detected",
            "tests_unprotected"} <= keys
    # the bare, noun-less keys are gone
    assert not ({"total", "protected", "detected", "unprotected"} & keys)


@pytest.mark.asyncio
async def test_get_defense_score_401_degrades():
    pa = FakeClient(
        raise_on={"/analytics/defense-score": ProjectAchillesError(401, "unauthorized")}
    )
    findings = await tools.get_defense_score(pa)
    assert findings[0].finding_type.value == "posture"
    assert "authentication" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_get_weak_techniques_sorts_ascending():
    pa = FakeClient(responses={"/analytics/defense-score/by-technique": {"data": [
        {"name": "T1003", "score": 80, "count": 5},
        {"name": "T1059", "score": 10, "count": 8},
        {"name": "T1055", "score": 50, "count": 3},
    ]}})
    findings = await tools.get_weak_techniques(pa, limit=2)
    assert len(findings) == 2
    assert "T1059" in findings[0].title  # weakest first
    assert any(r.id == "T1059" for r in findings[0].references)


@pytest.mark.asyncio
async def test_list_test_executions_uses_enriched_paginated_endpoint():
    # The plain /analytics/executions endpoint strips category/defender_detected/
    # severity/techniques, so the security-vs-hygiene branch is starved of data.
    # The enriched fields live at /analytics/executions/paginated (pageSize, not limit).
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": []}})
    await tools.list_test_executions(pa, limit=25)
    path, params = pa.calls[0]
    assert path == "/analytics/executions/paginated"
    assert params.get("pageSize") == 25
    assert "limit" not in params
    # "Recent" must be explicit, not reliant on an endpoint default ordering.
    assert params.get("sortField") == "routing.event_time"
    assert params.get("sortOrder") == "desc"


@pytest.mark.asyncio
async def test_list_test_executions_clamps_oversized_limit():
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": []}})
    await tools.list_test_executions(pa, limit=5000)
    _, params = pa.calls[0]
    assert params["pageSize"] == 100  # clamped from 5000


@pytest.mark.asyncio
async def test_list_test_executions_maps_unprotected():
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": [
        {"test_name": "Kerberoast", "hostname": "dc-01", "is_protected": False,
         "severity": "high", "techniques": ["T1558.003"]},
    ], "pagination": {"totalItems": 1}}})
    findings = await tools.list_test_executions(pa)
    assert findings[0].finding_type.value == "misconfig"
    assert findings[0].severity.value == "high"
    assert "dc-01" in (findings[0].entity.name or "")
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["outcome"] == "NOT blocked" and ev["check_kind"] == "security"


@pytest.mark.asyncio
async def test_list_test_executions_security_detected_not_blocked():
    # The enriched endpoint carries defender_detected — a branch that was dead
    # against the stripped /analytics/executions payload.
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": [
        {"test_name": "Mimikatz", "hostname": "dc-01", "is_protected": False,
         "defender_detected": True, "techniques": ["T1003"]},
    ]}})
    findings = await tools.list_test_executions(pa)
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["outcome"] == "detected, not blocked" and ev["check_kind"] == "security"
    assert any(r.id == "T1003" for r in findings[0].references)


@pytest.mark.asyncio
async def test_list_test_executions_hygiene_is_passed_not_blocked():
    # A cyber-hygiene control check is passed/not-passed, NOT blocked/not-blocked.
    # (A missing password policy is a config gap, not a "detection miss".)
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": [
        {"test_name": "Minimum Password Length", "hostname": "lt-01",
         "is_protected": False, "category": "cyber-hygiene", "severity": "high",
         "techniques": ["T1110"]},
        {"test_name": "SMB Encryption", "hostname": "lt-01",
         "is_protected": True, "category": "cyber-hygiene"},
    ]}})
    findings = await tools.list_test_executions(pa)
    ev0 = {e.key: e.value for e in findings[0].evidence}
    assert ev0["outcome"] == "not passed" and ev0["check_kind"] == "cyber-hygiene"
    assert "not passed" in findings[0].title
    assert findings[0].finding_type.value == "misconfig"
    ev1 = {e.key: e.value for e in findings[1].evidence}
    assert ev1["outcome"] == "passed"
    assert findings[1].finding_type.value == "posture"


@pytest.mark.asyncio
async def test_list_test_executions_hygiene_ignores_defender_detected():
    # defender_detected is meaningless for a config check (no attack launched).
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": [
        {"test_name": "Script Block Logging", "hostname": "lt-01",
         "is_protected": False, "defender_detected": True, "category": "cyber-hygiene"},
    ]}})
    findings = await tools.list_test_executions(pa)
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["outcome"] == "not passed"  # NOT "detected, not blocked"


@pytest.mark.asyncio
async def test_list_test_executions_hygiene_tolerates_category_spelling():
    # A backend separator/case tweak must NOT silently fall back to the security
    # "NOT blocked" branch (a quiet regression of exactly what this fix prevents).
    for cat in ("cyber_hygiene", "Cyber Hygiene", "CYBER-HYGIENE", " cyber-hygiene "):
        pa = FakeClient(responses={"/analytics/executions/paginated": {"data": [
            {"test_name": "SMB Encryption", "hostname": "lt-01",
             "is_protected": False, "category": cat}]}})
        findings = await tools.list_test_executions(pa)
        ev = {e.key: e.value for e in findings[0].evidence}
        assert ev["outcome"] == "not passed", f"variant {cat!r} fell through to security"
        assert ev["check_kind"] == "cyber-hygiene"


@pytest.mark.asyncio
async def test_list_risk_acceptances_maps():
    pa = FakeClient(responses={"/risk-acceptances": {"success": True, "data": [
        {"test_name": "Mimikatz", "scope": "global", "status": "active",
         "justification": "compensating control", "accepted_by_name": "James"},
    ], "total": 1}})
    findings = await tools.list_risk_acceptances(pa)
    assert "Mimikatz" in findings[0].title


@pytest.mark.asyncio
async def test_list_agents_maps():
    pa = FakeClient(responses={"/agent/admin/agents": {"success": True, "data": {"agents": [
        {"id": "a1", "hostname": "web-01", "os": "windows", "status": "active"},
    ], "total": 1}}})
    findings = await tools.list_agents(pa)
    assert findings[0].entity.name == "web-01"


@pytest.mark.asyncio
async def test_get_fleet_health_maps():
    pa = FakeClient(responses={"/agent/admin/metrics": {"success": True, "data": {
        "online": 8, "offline": 2, "total": 10, "pending_tasks": 3}}})
    findings = await tools.get_fleet_health(pa)
    assert findings[0].finding_type.value == "posture"
    assert "8/10" in findings[0].title
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["agents_total"] == "10" and ev["agents_online"] == "8"
    assert not ({"total", "online", "offline"} & set(ev))  # noun-carrying keys


@pytest.mark.asyncio
async def test_list_agents_403_degrades():
    pa = FakeClient(raise_on={"/agent/admin/agents": ProjectAchillesError(403, "forbidden")})
    findings = await tools.list_agents(pa)
    assert "not granted" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_get_defense_score_502_degrades():
    pa = FakeClient(
        raise_on={"/analytics/defense-score": ProjectAchillesError(502, "<html>bad gateway")}
    )
    findings = await tools.get_defense_score(pa)
    assert findings[0].finding_type.value == "posture"
    assert "unavailable" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_weak_techniques_puts_a_zero_score_first():
    pa = FakeClient(responses={"/analytics/defense-score/by-technique": [
        {"name": "T1059", "score": 40},
        {"name": "T1003", "score": 0},
        {"name": "T1021"},  # no score: unknown, sorts last
    ]})
    findings = await tools.get_weak_techniques(pa, limit=2)
    assert [f.references[0].id for f in findings] == ["T1003", "T1059"]
    assert findings[0].title == "Weak coverage: T1003 (0%)"


@pytest.mark.asyncio
async def test_weak_techniques_shows_a_missing_score_as_unknown_not_zero():
    pa = FakeClient(responses={"/analytics/defense-score/by-technique": [
        {"name": "T1059", "score": 40},
        {"name": "T1021"},  # no score
    ]})
    findings = await tools.get_weak_techniques(pa, limit=10)
    assert [f.references[0].id for f in findings] == ["T1059", "T1021"]
    assert findings[0].title == "Weak coverage: T1059 (40%)"
    unknown = findings[1]
    assert unknown.title == "No score: T1021"
    assert unknown.severity == "info"
    assert {e.key: e.value for e in unknown.evidence}["score"] == "unknown"


@pytest.mark.asyncio
@pytest.mark.parametrize("bad", ["", "n/a", True])
async def test_weak_techniques_unreadable_score_is_no_score_not_an_error(bad):
    pa = FakeClient(responses={"/analytics/defense-score/by-technique": [
        {"name": "T1059", "score": 40},
        {"name": "T1021", "score": bad},
    ]})
    findings = await tools.get_weak_techniques(pa, limit=10)
    assert [f.title for f in findings] == ["Weak coverage: T1059 (40%)", "No score: T1021"]
    no_score = findings[1]
    assert no_score.finding_type.value == "posture"
    assert no_score.severity == "info"
    assert no_score.recommended_action is not None
    action = no_score.recommended_action.summary.lower()
    assert "run a test" in action and "weak" not in action
    # a real score keeps the old shape
    assert findings[0].finding_type.value == "misconfig"


@pytest.mark.asyncio
async def test_weak_techniques_numeric_string_and_zero_are_scores():
    pa = FakeClient(responses={"/analytics/defense-score/by-technique": [
        {"name": "T1", "score": "55"}, {"name": "T2", "score": 0}, {"name": "T3", "score": "0"},
    ]})
    findings = await tools.get_weak_techniques(pa, limit=10)
    assert [f.title for f in findings] == [
        "Weak coverage: T2 (0%)", "Weak coverage: T3 (0%)", "Weak coverage: T1 (55%)"]


@pytest.mark.asyncio
async def test_get_weak_techniques_handles_bare_list():
    # Live PA returns a bare array (no {data} wrapper) for by-technique.
    pa = FakeClient(responses={"/analytics/defense-score/by-technique": [
        {"name": "T1059", "score": 10, "count": 8},
    ]})
    findings = await tools.get_weak_techniques(pa)
    assert "T1059" in findings[0].title


@pytest.mark.asyncio
async def test_find_tests_technique_uses_server_side_filter():
    pa = FakeClient(responses={"/browser/tests": {"count": 1, "tests": [
        {"uuid": "u1", "name": "Kerberoast", "category": "mitre-top10",
         "severity": "high", "techniques": ["T1558.003"], "target": ["windows-endpoint"],
         "threatActor": "APT29", "complexity": "medium", "description": "Roast SPNs."},
    ]}})
    findings = await tools.find_tests(pa, by="technique", value="T1558.003")
    # server-side filter param is sent
    path, params = pa.calls[0]
    assert path == "/browser/tests" and params == {"technique": "T1558.003"}
    # leading summary finding carries an exact count
    assert findings[0].finding_type.value == "posture"
    assert "1 tests match technique=T1558.003" in findings[0].title
    ev0 = {e.key: e.value for e in findings[0].evidence}
    assert ev0["total_matches"] == "1"
    # per-test finding maps os from target[] and emits a MITRE reference
    ev1 = {e.key: e.value for e in findings[1].evidence}
    assert ev1["os"] == "windows-endpoint"
    assert ev1["threat_actor"] == "APT29"
    assert findings[1].entity.kind.value == "rule"
    assert any(r.id == "T1558.003" for r in findings[1].references)


@pytest.mark.asyncio
async def test_find_tests_category_and_keyword_route_server_side():
    pa = FakeClient(responses={"/browser/tests": {"tests": []}})
    await tools.find_tests(pa, by="category", value="cyber-hygiene")
    await tools.find_tests(pa, by="keyword", value="mimikatz")
    assert pa.calls[0][1] == {"category": "cyber-hygiene"}
    assert pa.calls[1][1] == {"search": "mimikatz"}


@pytest.mark.asyncio
async def test_find_tests_actor_filters_client_side():
    # PA browser routes have no actor filter -> we fetch all and filter locally.
    pa = FakeClient(responses={"/browser/tests": {"tests": [
        {"uuid": "u1", "name": "A", "category": "intel-driven", "threatActor": "APT29"},
        {"uuid": "u2", "name": "B", "category": "intel-driven", "threatActor": "FIN7"},
    ]}})
    findings = await tools.find_tests(pa, by="actor", value="apt29")
    assert pa.calls[0][1] == {}  # no server-side param (FakeClient records `params or {}`)
    assert "1 tests match actor=apt29" in findings[0].title
    assert findings[1].entity.name == "A"


@pytest.mark.asyncio
async def test_find_tests_tag_and_tactic_filter_client_side():
    pa = FakeClient(responses={"/browser/tests": {"tests": [
        {"uuid": "u1", "name": "A", "category": "c", "tags": ["persistence"],
         "tactics": ["TA0003"]},
        {"uuid": "u2", "name": "B", "category": "c", "tags": ["exfil"], "tactics": ["TA0010"]},
    ]}})
    by_tag = await tools.find_tests(pa, by="tag", value="persistence")
    assert by_tag[0].title.startswith("1 tests match tag=persistence")
    by_tactic = await tools.find_tests(pa, by="tactic", value="TA0010")
    assert by_tactic[1].entity.name == "B"


@pytest.mark.asyncio
async def test_find_tests_bounds_output_but_counts_all():
    rows = [{"uuid": f"u{i}", "name": f"T{i}", "category": "c",
             "techniques": ["T1110"]} for i in range(30)]
    pa = FakeClient(responses={"/browser/tests": {"tests": rows}})
    findings = await tools.find_tests(pa, by="technique", value="T1110", limit=5)
    ev0 = {e.key: e.value for e in findings[0].evidence}
    assert ev0["total_matches"] == "30" and ev0["returned"] == "5"  # truncation never lies
    assert len(findings) == 1 + 5  # summary + 5 tests


@pytest.mark.asyncio
async def test_find_tests_empty_returns_only_summary():
    pa = FakeClient(responses={"/browser/tests": {"tests": []}})
    findings = await tools.find_tests(pa, by="technique", value="T9999")
    assert len(findings) == 1
    assert "0 tests match technique=T9999" in findings[0].title


@pytest.mark.asyncio
async def test_find_tests_invalid_by_returns_finding_not_raise():
    pa = FakeClient(responses={"/browser/tests": {"tests": []}})
    findings = await tools.find_tests(pa, by="planet", value="mars")
    assert len(findings) == 1
    assert "planet" in findings[0].title
    assert not pa.calls  # never hit the API


@pytest.mark.asyncio
async def test_find_tests_401_degrades():
    pa = FakeClient(raise_on={"/browser/tests": ProjectAchillesError(401, "unauthorized")})
    findings = await tools.find_tests(pa, by="technique", value="T1110")
    assert findings[0].finding_type.value == "posture"
    assert "authentication" in findings[0].title.lower()


@pytest.mark.asyncio
async def test_find_tests_flags_server_side_paging_as_lower_bound():
    # If /browser/tests ever pages (its `count` exceeds the rows it handed us),
    # len(rows) is only a LOWER BOUND and any client-side filter ran over a
    # partial page — so flag it instead of emitting a confident wrong count.
    rows = [{"uuid": f"u{i}", "name": f"T{i}", "category": "c",
             "techniques": ["T1110"]} for i in range(10)]
    pa = FakeClient(responses={"/browser/tests": {"count": 500, "tests": rows}})
    findings = await tools.find_tests(pa, by="technique", value="T1110", limit=5)
    ev0 = {e.key: e.value for e in findings[0].evidence}
    assert ev0["paging_truncated"] == "true"
    assert ev0["total_matches"] == "10"  # the rows we actually have (a lower bound)
    assert findings[0].title.startswith("≥10 tests match technique=T1110")


@pytest.mark.asyncio
async def test_find_tests_no_paging_flag_when_count_matches_rows():
    # The normal case: the endpoint returns the full filtered set (count == len).
    rows = [{"uuid": "u1", "name": "A", "category": "c", "techniques": ["T1110"]}]
    pa = FakeClient(responses={"/browser/tests": {"count": 1, "tests": rows}})
    findings = await tools.find_tests(pa, by="technique", value="T1110")
    ev0 = {e.key: e.value for e in findings[0].evidence}
    assert "paging_truncated" not in ev0
    assert findings[0].title.startswith("1 tests match")


_UUID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


@pytest.mark.asyncio
async def test_get_test_by_uuid_maps_full_detail():
    pa = FakeClient(responses={"/browser/tests/": {"test": {
        "uuid": _UUID, "name": "Kerberoast", "category": "mitre-top10",
        "subcategory": "credential-access", "severity": "high", "complexity": "medium",
        "techniques": ["T1558.003"], "tactics": ["TA0006"], "target": ["windows-endpoint"],
        "tags": ["kerberos"], "description": "Request SPNs and crack offline.",
        "stageCount": 2}}})
    findings = await tools.get_test(pa, _UUID)
    assert pa.calls[0][0] == f"/browser/tests/{_UUID}"
    f = findings[0]
    assert f.title == "Test: Kerberoast" and f.entity.kind.value == "rule"
    ev = {e.key: e.value for e in f.evidence}
    assert ev["os"] == "windows-endpoint" and ev["stage_count"] == "2"
    assert ev["subcategory"] == "credential-access"
    assert any(r.id == "T1558.003" for r in f.references)


@pytest.mark.asyncio
async def test_get_test_by_uuid_404_is_graceful():
    pa = FakeClient(raise_on={"/browser/tests/": ProjectAchillesError(404, "not found")})
    findings = await tools.get_test(pa, _UUID)
    assert len(findings) == 1
    assert "no test found" in findings[0].title.lower()
    assert findings[0].finding_type.value == "posture"


@pytest.mark.asyncio
async def test_get_test_by_name_resolves_via_search():
    pa = FakeClient(responses={"/browser/tests": {"tests": [
        {"uuid": "u1", "name": "Kerberoast", "category": "mitre-top10",
         "description": "d", "techniques": []},
    ]}})
    findings = await tools.get_test(pa, "Kerberoast")
    assert pa.calls[0] == ("/browser/tests", {"search": "Kerberoast"})
    assert findings[0].title == "Test: Kerberoast"


@pytest.mark.asyncio
async def test_get_test_by_name_ambiguous_asks_for_uuid():
    pa = FakeClient(responses={"/browser/tests": {"tests": [
        {"uuid": "u1", "name": "Dump LSASS", "category": "c"},
        {"uuid": "u2", "name": "Dump LSASS via comsvcs", "category": "c"},
    ]}})
    findings = await tools.get_test(pa, "Dump")
    assert len(findings) == 1
    assert "specify by uuid" in findings[0].title.lower()
    ev = {e.key: e.value for e in findings[0].evidence}
    assert ev["Dump LSASS"] == "u1"  # candidates listed name->uuid


@pytest.mark.asyncio
async def test_get_test_by_name_not_found():
    pa = FakeClient(responses={"/browser/tests": {"tests": []}})
    findings = await tools.get_test(pa, "Nonexistent")
    assert "no test found" in findings[0].title.lower()


def _exec_rows(rows):
    return {"data": rows, "pagination": {"totalItems": len(rows)}}


def _bundle_row(cid, name, validator, protected):
    return {
        "is_bundle_control": True, "bundle_name": "Identity Endpoint Posture Bundle",
        "control_id": cid, "control_validator": validator, "test_name": name,
        "is_protected": protected, "hostname": "LT-TPL-L50", "severity": "high",
        "techniques": ["T1078.004"] if not protected else [],
        "timestamp": "2026-07-19T03:00:10Z", "category": "cyber-hygiene",
    }


@pytest.mark.asyncio
async def test_list_test_executions_rolls_up_a_bundle_run():
    rows = [_bundle_row(f"CH-{i}", f"ctl{i}", "Cloud Credential Protection",
                        protected=(i > 6)) for i in range(22)]  # 7 failing (i=0..6)
    pa = FakeClient(responses={"/analytics/executions/paginated": _exec_rows(rows)})
    findings = await tools.list_test_executions(pa, days=7, limit=25)
    # exactly ONE rollup finding for the bundle run, not 22 flat rows
    bundle_findings = [f for f in findings if "Identity Endpoint Posture Bundle" in f.title]
    assert len(bundle_findings) == 1
    f = bundle_findings[0]
    assert "15/22" in f.title and "LT-TPL-L50" in f.title
    ev = {e.key: e.value for e in f.evidence}
    assert ev.get("failed") == "7"


@pytest.mark.asyncio
async def test_list_test_executions_bundle_truncated_window_is_flagged():
    # 10 passing bundle rows fetched, but the server says 40 total rows exist in
    # the window -> the rollup would otherwise be COMPLIANT over an INCOMPLETE
    # sample. Must be flagged, not reported as a flat COMPLIANT verdict.
    rows = [_bundle_row(f"CH-{i}", f"ctl{i}", "V", protected=True) for i in range(10)]
    resp = {"data": rows, "pagination": {"totalItems": 40}}
    pa = FakeClient(responses={"/analytics/executions/paginated": resp})
    findings = await tools.list_test_executions(pa, days=7, limit=25)
    bundle_findings = [f for f in findings if "Identity Endpoint Posture Bundle" in f.title]
    assert len(bundle_findings) == 1
    f = bundle_findings[0]
    assert "COMPLIANT (in fetched window)" in f.title
    assert "NON-COMPLIANT" not in f.title
    ev = {e.key: e.value for e in f.evidence}
    assert "window_truncated" in ev
    assert "10" in ev["window_truncated"] and "40" in ev["window_truncated"]


@pytest.mark.asyncio
async def test_list_test_executions_bundle_not_truncated_not_flagged():
    rows = [_bundle_row(f"CH-{i}", f"ctl{i}", "V", protected=True) for i in range(10)]
    resp = {"data": rows, "pagination": {"totalItems": 10}}
    pa = FakeClient(responses={"/analytics/executions/paginated": resp})
    findings = await tools.list_test_executions(pa, days=7, limit=25)
    f = [f for f in findings if "Identity Endpoint Posture Bundle" in f.title][0]
    assert "COMPLIANT (in fetched window)" not in f.title
    assert f.title.endswith("COMPLIANT (10/10 controls passed)")
    ev = {e.key: e.value for e in f.evidence}
    assert "window_truncated" not in ev


@pytest.mark.asyncio
async def test_list_test_executions_bundle_severity_matches_failing_control_severity():
    # All failing controls are "medium" severity (not critical/high) -> the
    # rollup severity must be medium, not a hardcoded high.
    rows = [
        {**_bundle_row(f"CH-{i}", f"ctl{i}", "V", protected=(i > 1)), "severity": "medium"}
        for i in range(5)
    ]
    pa = FakeClient(responses={"/analytics/executions/paginated": _exec_rows(rows)})
    findings = await tools.list_test_executions(pa, days=7, limit=25)
    f = [f for f in findings if "Identity Endpoint Posture Bundle" in f.title][0]
    assert "NON-COMPLIANT" in f.title
    assert f.severity.value == "medium"


@pytest.mark.asyncio
async def test_list_test_executions_bundle_overflow_uses_more_not_shown():
    rows = [_bundle_row(f"CH-{i}", f"ctl{i}", "V", protected=False) for i in range(20)]
    pa = FakeClient(responses={"/analytics/executions/paginated": _exec_rows(rows)})
    findings = await tools.list_test_executions(pa, days=7, limit=25)
    f = [f for f in findings if "Identity Endpoint Posture Bundle" in f.title][0]
    control_ev = [e for e in f.evidence if e.key.startswith("failing_control_")]
    assert len(control_ev) <= 15
    assert any(e.key == "more_not_shown" for e in f.evidence)


@pytest.mark.asyncio
async def test_list_test_executions_mixes_bundle_and_single_rows():
    single = {
        "is_bundle_control": False, "test_name": "Brute Force SSH",
        "is_protected": False, "hostname": "web-01", "severity": "high",
        "techniques": ["T1110"], "timestamp": "2026-07-19T01:00:00Z",
        "category": "security",
    }
    rows = [_bundle_row("CH-1", "ctl1", "V", protected=True),
            _bundle_row("CH-2", "ctl2", "V", protected=False), single]
    pa = FakeClient(responses={"/analytics/executions/paginated": _exec_rows(rows)})
    findings = await tools.list_test_executions(pa, days=7, limit=25)
    titles = " || ".join(f.title for f in findings)
    assert "Identity Endpoint Posture Bundle on LT-TPL-L50" in titles  # rollup
    assert "Brute Force SSH" in titles                                  # single row kept
    # one rollup + one single = 2 findings
    assert len(findings) == 2


@pytest.mark.asyncio
async def test_list_test_executions_scoping_params_passed_through():
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": []}})
    await tools.list_test_executions(pa, test="Kerberoast", tag="windows", hostname="dc-01")
    _, params = pa.calls[0]
    assert params.get("tests") == "Kerberoast"
    assert params.get("tags") == "windows"
    assert params.get("hostnames") == "dc-01"


@pytest.mark.asyncio
async def test_list_test_executions_no_scope_is_unchanged():
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": []}})
    await tools.list_test_executions(pa)
    _, params = pa.calls[0]
    for k in ("tests", "tags", "hostnames"):
        assert k not in params  # empty params omitted -> byte-identical to today


@pytest.mark.asyncio
async def test_list_test_executions_scope_excludes_other_hosts():
    # Phantom-host repro: caller scopes to test X; the endpoint (filtered) returns
    # only X's host. The tool must not invent or leak an unrelated host.
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": [
        {"test_name": "Kerberoast", "hostname": "dc-01", "is_protected": False,
         "severity": "high", "techniques": ["T1558.003"]},
    ], "pagination": {"totalItems": 1}}})
    findings = await tools.list_test_executions(pa, test="Kerberoast")
    hosts = {f.entity.name for f in findings if f.entity}
    assert hosts == {"dc-01"}


@pytest.mark.asyncio
async def test_list_test_executions_rejects_bad_scope_charset():
    pa = FakeClient(responses={"/analytics/executions/paginated": {"data": []}})
    findings = await tools.list_test_executions(pa, test="bad\nvalue")
    assert findings[0].finding_type.value == "posture"
    assert "scope" in findings[0].title.lower() or "character" in findings[0].title.lower()
    assert pa.calls == []  # rejected pre-request


@pytest.mark.asyncio
async def test_find_tests_unknown_by_is_graceful_finding():
    # tools-layer keeps its floor even though the wrapper now advertises an enum.
    class _Fake:
        async def get(self, path, params=None): return {}
    findings = await tools.find_tests(_Fake(), by="bogus", value="x")
    assert findings[0].finding_type.value == "posture"
    assert "Unknown search dimension" in findings[0].title


@pytest.mark.asyncio
async def test_find_tests_rejects_oversized_value():
    pa = FakeClient(responses={"/browser/tests": {"data": []}})
    findings = await tools.find_tests(pa, by="keyword", value="x" * 129)
    assert findings[0].finding_type.value == "posture"
    assert pa.calls == []  # rejected pre-request


@pytest.mark.asyncio
async def test_find_tests_allows_normal_multiword_value():
    pa = FakeClient(responses={"/browser/tests": {"data": []}})
    await tools.find_tests(pa, by="keyword", value="pass the hash (T1550.002)")
    assert pa.calls  # normal search reached the API


# ---------- truncation disclosure ----------

@pytest.mark.asyncio
async def test_list_agents_disclose_the_fleet_total():
    # The fleet endpoint reports its total under `data`; a bounded page that
    # says nothing reads as the whole fleet.
    agents = [{"id": f"a{i}", "hostname": f"host-{i}", "os": "windows",
               "status": "active"} for i in range(2)]
    pa = FakeClient(responses={"/agent/admin/agents": {
        "success": True, "data": {"agents": agents, "total": 22}}})
    findings = await tools.list_agents(pa, limit=2)
    assert "Showing 2 of 22" in findings[-1].title


@pytest.mark.asyncio
async def test_list_agents_quiet_when_the_page_is_the_fleet():
    pa = FakeClient(responses={"/agent/admin/agents": {"success": True, "data": {
        "agents": [{"id": "a1", "hostname": "web-01", "os": "windows",
                    "status": "active"}], "total": 1}}})
    findings = await tools.list_agents(pa)
    assert all("Showing" not in f.title for f in findings)


@pytest.mark.asyncio
async def test_risk_acceptances_read_the_top_level_total():
    # /risk-acceptances reports `total` at the top level, not under `data` —
    # the two ProjectAchilles endpoints differ.
    rows = [{"test_name": f"T{i}", "scope": "global", "accepted_by_name": "x"}
            for i in range(2)]
    pa = FakeClient(responses={"/risk-acceptances": {
        "success": True, "data": rows, "total": 9}})
    findings = await tools.list_risk_acceptances(pa, limit=2)
    assert "Showing 2 of 9" in findings[-1].title
