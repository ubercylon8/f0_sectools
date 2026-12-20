"""The --incident-shape mode of the Defender smoke script: what it prints must hold no title,
name, id or figure from the tenant, only the kind of value in each summary field and yes/no
answers about what the invented tenant could not settle."""
from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any

import pytest
from f0_sectools_core.auth.graph import GraphError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # scripts/ importable, as when run
from scripts.live_smoke_defender import incident_shape_lines  # noqa: E402

DEVICE = "4f2a9c1b8e7d6a5f4e3d2c1b0a9f8e7d6c5b4a39"
USER = "7c3e1a2b-4d5e-4f60-8a9b-0c1d2e3f4a5b"
COUNTS = {"high": 14, "medium": 21, "low": 9, "informational": 3}


def _alert(i: int, technique: str, evidence: list[dict[str, Any]]) -> dict[str, Any]:
    return {"id": f"da-{i:02d}", "title": "Secret alert title", "severity": "high",
            "status": "new", "category": "Execution", "mitreTechniques": [technique],
            "createdDateTime": f"2026-12-01T00:{i:02d}:00Z", "evidence": evidence}


HOST = {"@odata.type": "#microsoft.graph.security.deviceEvidence",
        "deviceDnsName": "ws-secret.corp.example", "mdeDeviceId": DEVICE}
NO_UPN = {"@odata.type": "#microsoft.graph.security.userEvidence",
          "userAccount": {"accountName": "svc-secret", "azureAdUserId": USER}}
ALERTS = [_alert(0, "T1566.001", [HOST])] + [_alert(i, "T1059.001", [HOST, NO_UPN])
                                            for i in range(1, 28)]
INCIDENT = {"id": "8812", "displayName": "Secret incident name", "severity": "high",
            "status": "active", "createdDateTime": "2026-12-01T00:00:00Z", "alerts": ALERTS}


class Fake:
    def __init__(self, *, total: int | None = 47, fail_counts: bool = False,
                 incidents: bool = True) -> None:
        self.total, self.fail_counts, self.incidents = total, fail_counts, incidents

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        params = dict(params or {})
        if path.endswith("/8812"):
            return INCIDENT
        if params.get("$select") == "id":
            if self.fail_counts:
                raise GraphError(503, "unavailable for ws-secret.corp.example")
            flt = params.get("$filter", "")
            sev = next((s for s in COUNTS if f"'{s}'" in flt), None)
            n = COUNTS[sev] if sev else self.total
            return {"value": []} if n is None else {"value": [], "@odata.count": n}
        rows = [INCIDENT] if self.incidents else []
        return {"value": rows, "@odata.count": len(rows)}


def _printed(lines: list[str]) -> str:
    return "\n".join(lines)


@pytest.mark.asyncio
async def test_shape_lines_hold_no_name_id_or_figure():
    text = _printed(await incident_shape_lines(Fake()))
    for secret in ("Secret", "secret", DEVICE, USER, "8812", "T1566", "T1059"):
        assert secret not in text
    assert not re.search(r"\d", text)


@pytest.mark.asyncio
async def test_shape_lines_answer_the_questions_the_invented_tenant_cannot():
    lines = await incident_shape_lines(Fake())
    assert "list_incidents summary: posture [" in lines[0]
    assert "incidents_total=number" in lines[0] and "incidents_high=number" in lines[0]
    assert "every summary count was read: yes" in lines
    assert "the severity counts exceed the total: no" in lines
    assert "every incident has one of the four severities: yes" in lines
    assert "get_incident techniques listed: yes" in lines
    assert "every technique is a well-formed id: yes" in lines
    assert "a technique is only on an alert beyond those shown: yes" in lines
    assert "every host has a device id: yes" in lines
    assert "every account has an object id: yes" in lines
    assert "an account has no sign-in name: yes" in lines


@pytest.mark.asyncio
async def test_shape_lines_report_unread_counts_without_their_message():
    lines = await incident_shape_lines(Fake(fail_counts=True))
    assert "every summary count was read: no" in lines
    assert "every incident has one of the four severities: not checked" in lines
    assert "unavailable" not in _printed(lines)


@pytest.mark.asyncio
async def test_shape_lines_say_so_when_there_is_no_incident_to_open():
    lines = await incident_shape_lines(Fake(incidents=False))
    assert "get_incident: skipped (no incident row)" in lines


@pytest.mark.asyncio
async def test_shape_lines_record_the_time_of_each_call():
    timings: dict[str, float] = {}
    await incident_shape_lines(Fake(), timings=timings)
    assert set(timings) == {"list_incidents", "get_incident"}


@pytest.mark.asyncio
async def test_shape_lines_say_so_when_list_incidents_gives_no_summary():
    class Denied:
        async def get(self, path, params=None):
            raise GraphError(403, "Forbidden")

    assert await incident_shape_lines(Denied()) == [
        "list_incidents: no summary (a posture finding came back instead)"]


@pytest.mark.asyncio
async def test_shape_lines_say_when_graph_ignored_a_severity_filter():
    class Ignores(Fake):
        async def get(self, path, params=None):
            if dict(params or {}).get("$select") == "id":
                return {"value": [], "@odata.count": 47}
            return await super().get(path, params)

    lines = await incident_shape_lines(Ignores())
    assert "the severity counts exceed the total: yes" in lines
    assert "every summary count was read: no" in lines


@pytest.mark.asyncio
async def test_shape_lines_say_so_when_get_incident_gives_no_incident():
    class Gone(Fake):
        async def get(self, path, params=None):
            if path.endswith("/8812"):
                raise GraphError(404, "not found")
            return await super().get(path, params)

    lines = await incident_shape_lines(Gone())
    assert lines[-1] == "get_incident: no incident finding (a posture finding came back)"
