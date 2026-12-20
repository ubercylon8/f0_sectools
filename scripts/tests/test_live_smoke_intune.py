"""The --shape mode of the Intune smoke script: what it prints must hold no title, name or
figure from the tenant, only the kind of value in each summary field and yes/no answers
about what the mocks could not settle."""
from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from f0_sectools_core.auth.graph import GraphError

from scripts.live_smoke_intune import shape_lines

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
DEVICES = "/deviceManagement/managedDevices"


def _dev(i: int, *, encrypted: bool = True, days: int = 1, state: str = "compliant",
         os_name: str = "Windows") -> dict[str, Any]:
    return {"id": f"id-{i}", "deviceName": f"HOST-{i:03d}", "operatingSystem": os_name,
            "osVersion": "1", "complianceState": state, "isEncrypted": encrypted,
            "managedDeviceOwnerType": "company", "userPrincipalName": "ada@corp.example",
            "lastSyncDateTime": (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")}


class Fake:
    def __init__(self, devices: list[dict[str, Any]], *, compliant: int | None = None,
                 fail_list: bool = False) -> None:
        self.devices, self.fail_list = devices, fail_list
        self.compliant = len(devices) if compliant is None else compliant

    async def get(self, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        if path.endswith("StateSummary"):
            bad = sum(1 for d in self.devices if d["complianceState"] == "noncompliant")
            return {"compliantDeviceCount": self.compliant - bad,
                    "nonCompliantDeviceCount": bad}
        return {"value": self.devices[: int((params or {}).get("$top", 25))]}

    async def get_up_to(self, path: str, params: dict[str, Any] | None = None, *, cap: int,
                        max_pages: int = 50) -> tuple[list[dict[str, Any]], bool]:
        assert path == DEVICES
        if self.fail_list:
            raise GraphError(400, "HOST-001 refused")
        rows = self.devices
        if "lastSyncDateTime le" in str((params or {}).get("$filter", "")):
            rows = [d for d in rows if d["lastSyncDateTime"] <= str(params["$filter"]).split()[-1]]
        return rows[:cap], len(rows) > cap


def _fleet() -> list[dict[str, Any]]:
    return ([_dev(i, encrypted=False, days=40 + i, state="noncompliant") for i in range(3)]
            + [_dev(10 + i, days=60 + i) for i in range(30)]
            + [_dev(50 + i) for i in range(7)] + [_dev(90, os_name="Linux", encrypted=False)])


@pytest.mark.asyncio
async def test_shape_lines_hold_no_name_or_figure_from_the_tenant():
    text = "\n".join(await shape_lines(Fake(_fleet()), now=NOW))
    assert "HOST-" not in text and "corp.example" not in text and "Windows" not in text
    # no figure: the only digits allowed are those inside evidence key names (none today)
    assert not re.search(r"\d", text), text


@pytest.mark.asyncio
async def test_shape_lines_name_each_summary_field_and_the_kind_of_its_value():
    lines = await shape_lines(Fake(_fleet()), now=NOW)
    summary = lines[0]
    assert summary.startswith("get_compliance_summary: ")
    for field in ("devices_total=number", "devices_stale=number", "devices_unencrypted=number",
                  "unencrypted_by_os=text", "all_three_gaps=number",
                  "devices_encryption_not_reported=number"):
        assert field in summary, field
    assert "device list: complete" in lines
    assert "device list matches the compliance counts: yes" in lines
    assert "an OS other than Linux reads not-encrypted on all its devices: no" in lines
    assert "a device has a sync date before this century: no" in lines
    assert "a device has no readable sync date: no" in lines
    assert "stale rows carry a gaps line: yes" in lines
    assert "stale note states a total: yes, equal to the summary's stale count" in lines


@pytest.mark.asyncio
async def test_shape_lines_say_when_the_counts_do_not_reconcile():
    lines = await shape_lines(Fake(_fleet(), compliant=5), now=NOW)
    assert "device list matches the compliance counts: no" in lines


@pytest.mark.asyncio
async def test_shape_lines_report_a_device_list_that_could_not_be_read_without_its_message():
    lines = await shape_lines(Fake(_fleet(), fail_list=True), now=NOW)
    text = "\n".join(lines)
    assert "device list: not read (HTTP 400)" in lines
    assert "devices_stale=not-read" in lines[0]
    assert "HOST-" not in text and "refused" not in text
    assert any(line.startswith("list_stale_devices: error GraphError") for line in lines)


@pytest.mark.asyncio
async def test_shape_lines_flag_an_os_that_never_reads_encrypted_and_a_default_date():
    fleet = _fleet() + [_dev(200 + i, os_name="ChromeOS", encrypted=False) for i in range(5)]
    fleet[-1]["lastSyncDateTime"] = "0001-01-01T00:00:00Z"
    fleet[-2]["lastSyncDateTime"] = ""
    lines = await shape_lines(Fake(fleet), now=NOW)
    assert "an OS other than Linux reads not-encrypted on all its devices: yes" in lines
    assert "a device has a sync date before this century: yes" in lines
    assert "a device has no readable sync date: yes" in lines
    assert "ChromeOS" not in "\n".join(lines)


@pytest.mark.asyncio
async def test_shape_lines_time_the_summary_and_the_stale_list_apart():
    timings: dict[str, float] = {}
    await shape_lines(Fake(_fleet()), now=NOW, timings=timings)
    assert set(timings) == {"get_compliance_summary", "list_stale_devices"}
    assert all(t >= 0 for t in timings.values())
