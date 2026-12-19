"""The Entra smoke script's --shape mode: what it prints must hold nothing from the tenant."""
from __future__ import annotations

import pytest
from f0_sectools_core.paging import summary_finding
from f0_sectools_core.schema.findings import Evidence, Finding, FindingType, Severity

from scripts.live_smoke_entra import filter_checks, shape_line

ADA, ADA_ID = "ada@corp.example", "11111111-2222-3333-4444-555555555555"
BOB = "bob@corp.example"


def _row(title: str) -> Finding:
    return Finding(source="entra", finding_type=FindingType.hunt_result,
                   severity=Severity.info, title=title,
                   evidence=[Evidence(key="actor", value=ADA)])


def test_shape_line_holds_no_title_name_or_figure():
    head = summary_finding("entra", "Directory changes: 4242 in the last 24 hours", [
        Evidence(key="changes_read", value="4242"),
        Evidence(key="failed", value="at least 17"),
        Evidence(key="scan_complete", value="no"),
        Evidence(key="sensitive_1", value="Add member to role: 31"),
        Evidence(key="actor_match", value="scanned records only"),
        Evidence(key="method_counts_source", value="not read"),
    ])
    line = shape_line("changes", [head, _row(f"Update user by {ADA}")])
    assert line == (
        "changes: findings=several rows=yes first=posture [changes_read=count "
        "failed=count scan_complete=no sensitive_1=name:count actor_match=text "
        "method_counts_source=not-read]")
    for leaked in ("4242", "17", "31", "ada", "Add member", "Directory changes"):
        assert leaked not in line


def test_shape_line_for_one_finding_and_for_none():
    head = summary_finding("entra", "No sign-ins found", [])
    assert shape_line("sign-ins", [head]) == "sign-ins: findings=1 rows=no first=posture []"
    assert shape_line("sign-ins", []) == "sign-ins: findings=0"


def _audit(actor=ADA, actor_id=ADA_ID, app=None, target_upn=BOB, target_name="Bob Stone",
           when="2026-12-18T10:00:00Z"):
    by = ({"user": None, "app": {"displayName": app}} if app else
          {"user": {"id": actor_id, "userPrincipalName": actor}, "app": None})
    return {"activityDateTime": when, "activityDisplayName": "Update user",
            "category": "UserManagement", "result": "success",
            "loggedByService": "Core Directory", "initiatedBy": by,
            "targetResources": [{"id": "t-1", "type": "User" if target_upn else "Group",
                                 "displayName": target_name,
                                 "userPrincipalName": target_upn}]}


def _sign_in():
    return {"createdDateTime": "2026-12-18T10:00:00Z", "userPrincipalName": ADA,
            "userId": ADA_ID, "ipAddress": "203.0.113.7",
            "location": {"countryOrRegion": "PT"}, "status": {"errorCode": 0},
            "signInEventTypes": ["interactiveUser"]}


class FakeGraph:
    """Returns every record whatever the filter, as the platform does for a filter it
    ignores; `honours_actor_id` makes it apply the one on the initiating user's id."""

    def __init__(self, audits, sign_ins, honours_actor_id=False):
        self.audits, self.sign_ins, self.honours = audits, sign_ins, honours_actor_id

    async def get(self, path, params=None):
        flt = (params or {}).get("$filter", "")
        if path == "/users":
            name = flt.removeprefix("userPrincipalName eq '").removesuffix("'").lower()
            known = {ADA: ADA_ID, BOB: "b-1"}
            hit = [{"id": known[name], "userPrincipalName": name}] if name in known else []
            return {"value": hit}
        assert path == "/auditLogs/directoryAudits"
        if self.honours and "initiatedBy/user/id eq" in flt:
            return {"value": [a for a in self.audits
                              if (a["initiatedBy"]["user"] or {}).get("id") == ADA_ID]}
        return {"value": self.audits}

    async def get_up_to(self, path, params=None, *, cap):
        return (self.sign_ins if path.endswith("/signIns") else self.audits), False

    async def get_all(self, path, params=None):
        assert path == "/groups" and params["$filter"] == "isAssignableToRole eq true"
        return [{"id": "g-1"}]


AUDITS = [
    _audit(when="2026-12-18T12:00:00Z"),
    _audit(actor=BOB, actor_id="b-1", when="2026-12-18T11:00:00Z"),
    _audit(app="Provisioning Service", target_upn=None, target_name="Helpdesk Admins",
           when="2026-12-18T10:00:00Z"),
]


@pytest.mark.asyncio
async def test_filter_checks_answer_without_a_name_or_an_address():
    lines = await filter_checks(FakeGraph(AUDITS, [_sign_in()]))
    text = "\n".join(lines)
    assert lines[0] == "audit log, no $orderby: newest first"
    assert "platform filter initiatedBy/user/id eq: ignored" in lines
    assert ("tool actor = a user's sign-in name. as stored: rows; other case: rows"
            in lines)
    assert "tool sign-ins by ip_address: rows" in lines
    assert "role-assignable groups: read" in lines
    assert len(lines) == 9
    for leaked in ("ada", "bob", "corp.example", "203.0.113", "Provisioning", "Helpdesk",
                   ADA_ID):
        assert leaked.lower() not in text.lower()


@pytest.mark.asyncio
async def test_filter_checks_say_when_the_actor_id_filter_is_honoured():
    lines = await filter_checks(FakeGraph(AUDITS, [_sign_in()], honours_actor_id=True))
    assert "platform filter initiatedBy/user/id eq: honoured" in lines


@pytest.mark.asyncio
async def test_filter_checks_with_an_empty_log_say_so():
    assert await filter_checks(FakeGraph([], [])) == [
        "filter checks: no directory changes in the last 7 days to test with"]


@pytest.mark.asyncio
async def test_filter_checks_report_an_error_by_type_only():
    class Refusing(FakeGraph):
        async def get_up_to(self, path, params=None, *, cap):
            raise RuntimeError(f"bad filter near {ADA}")

    lines = await filter_checks(Refusing(AUDITS, []))
    assert lines == ["filter checks: the audit log read failed (error RuntimeError)"]
