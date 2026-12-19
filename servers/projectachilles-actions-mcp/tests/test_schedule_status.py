"""set_schedule_status gate tests."""
from __future__ import annotations

import json

import httpx
import pytest
import respx
from f0_pa_actions_mcp.client import ProjectAchillesClient
from f0_pa_actions_mcp.tools import set_schedule_status
from f0_sectools_core.auth.config import ProjectAchillesConfig
from f0_sectools_core.gating.actions import ApprovalStore, AuditLog, GatedAction, TokenStore

BASE = "https://org.agent.example.com"


def _cfg() -> ProjectAchillesConfig:
    return ProjectAchillesConfig(base_url=BASE, api_key="pa_test", allow_write=True)


def _gate(tmp_path, name: str, enabled: bool = True, confirm_mode: str = "token") -> GatedAction:
    return GatedAction(
        name,
        enabled=enabled,
        audit=AuditLog(str(tmp_path / "audit.log")),
        token_store=TokenStore(str(tmp_path / "pending")),
        approvals=ApprovalStore(str(tmp_path / "gating")),
        confirm_mode=confirm_mode,
    )


@pytest.mark.asyncio
async def test_pause_no_token_returns_intent_no_call(tmp_path):
    with respx.mock(assert_all_called=False) as router:
        patch = router.patch(f"{BASE}/api/agent/admin/schedules/sched-1")
        gate = _gate(tmp_path, "projectachilles.set_schedule_status")
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "paused")
    assert patch.called is False
    assert "Pending action" in findings[0].title
    assert "sched-1:paused" in findings[0].recommended_action.summary


@pytest.mark.asyncio
async def test_pause_token_bound_to_status_not_reusable_for_resume(tmp_path):
    with respx.mock(assert_all_called=False) as router:
        patch = router.patch(f"{BASE}/api/agent/admin/schedules/sched-1")
        gate = _gate(tmp_path, "projectachilles.set_schedule_status")
        store = TokenStore(str(tmp_path / "pending"))
        token = store.issue("projectachilles.set_schedule_status", "sched-1:paused")
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "active", token)
    assert patch.called is False                 # pause token can't resume
    assert "not taken" in findings[0].title


@pytest.mark.asyncio
async def test_pause_valid_token_patches_status(tmp_path):
    with respx.mock() as router:
        patch = router.patch(f"{BASE}/api/agent/admin/schedules/sched-1").mock(
            return_value=httpx.Response(200, json={"data": {
                "id": "sched-1", "status": "paused", "next_run_at": None,
            }})
        )
        gate = _gate(tmp_path, "projectachilles.set_schedule_status")
        store = TokenStore(str(tmp_path / "pending"))
        token = store.issue("projectachilles.set_schedule_status", "sched-1:paused")
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "paused", token)
    assert patch.call_count == 1
    assert json.loads(patch.calls[0].request.content) == {"status": "paused"}
    assert "Action completed" in findings[0].title
    assert any(ev.key == "status" and ev.value == "paused" for ev in findings[0].evidence)


@pytest.mark.asyncio
async def test_empty_schedule_id_guides_without_gate(tmp_path):
    gate = _gate(tmp_path, "projectachilles.set_schedule_status")
    async with ProjectAchillesClient(_cfg()) as pa:
        findings = await set_schedule_status(pa, gate, "  ", "paused")
    assert "schedule_id" in findings[0].title


@pytest.mark.asyncio
async def test_bad_charset_schedule_id_guides_without_gate(tmp_path):
    gate = _gate(tmp_path, "projectachilles.set_schedule_status")
    with respx.mock(assert_all_called=False):
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched;rm -rf", "paused")
    assert len(findings) == 1
    assert "unsupported characters" in findings[0].title


@pytest.mark.asyncio
async def test_pause_same_call_after_approval_executes(tmp_path):
    with respx.mock() as router:
        patch = router.patch(f"{BASE}/api/agent/admin/schedules/sched-1").mock(
            return_value=httpx.Response(200, json={"data": {
                "id": "sched-1", "status": "paused", "next_run_at": None,
            }})
        )
        gate = _gate(tmp_path, "projectachilles.set_schedule_status")
        gate.approvals.approve("projectachilles.set_schedule_status", "sched-1:paused")
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "paused")
    assert patch.call_count == 1
    assert "Action completed" in findings[0].title


@pytest.mark.asyncio
async def test_set_schedule_status_chat_mode_intent_text(tmp_path):
    with respx.mock(assert_all_called=False) as router:
        router.patch(f"{BASE}/api/agent/admin/schedules/sched-1")
        gate = _gate(tmp_path, "projectachilles.set_schedule_status", confirm_mode="chat")
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "paused")
    assert "approved" in findings[0].recommended_action.summary.lower()


# ── cloud model boundary: refuse on the first call ──────────────────────────

MSG = "refused while tool results go to a hosted model"
NAME = "projectachilles.set_schedule_status"


@pytest.mark.asyncio
async def test_cloud_refuses_on_first_call_no_http_no_request(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        router.patch(f"{BASE}/api/agent/admin/schedules/sched-1")
        gate = _gate(tmp_path, NAME)
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "paused")
        assert len(router.calls) == 0
    assert len(findings) == 1
    assert findings[0].source == "projectachilles"
    assert MSG in findings[0].title
    assert gate.approvals.list_pending() == []


@pytest.mark.asyncio
async def test_cloud_refuses_before_argument_validation(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        gate = _gate(tmp_path, NAME)
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "", "bogus")
        assert len(router.calls) == 0
    assert len(findings) == 1 and MSG in findings[0].title


@pytest.mark.asyncio
async def test_cloud_refuses_with_a_valid_token(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        router.patch(f"{BASE}/api/agent/admin/schedules/sched-1")
        gate = _gate(tmp_path, NAME)
        token = gate.token_store.issue(NAME, "sched-1:paused")
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "paused", token)
        assert len(router.calls) == 0
    assert len(findings) == 1 and MSG in findings[0].title
    assert gate.token_store.consume(NAME, "sched-1:paused", token) is True
    assert gate.approvals.list_pending() == []


@pytest.mark.asyncio
async def test_cloud_with_flag_off_gives_the_cloud_refusal(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        gate = _gate(tmp_path, NAME, enabled=False)
        async with ProjectAchillesClient(_cfg()) as pa:
            findings = await set_schedule_status(pa, gate, "sched-1", "paused")
        assert len(router.calls) == 0
    assert len(findings) == 1 and MSG in findings[0].title
    assert "ALLOW_WRITE" not in findings[0].recommended_action.summary
