import ast
import json
from pathlib import Path

import pytest
from f0_sectools_core.gating.actions import (
    ApprovalStore,
    AuditLog,
    AuditWriteFailed,
    CloudBoundaryDenied,
    GatedAction,
    GateDenied,
    TokenStore,
    gating_dir,
)
from f0_sectools_core.gating.cloud import cloud_refusal
from f0_sectools_core.schema.findings import FindingType, Severity


def _gate(tmp_path, enabled, confirm_mode="token"):
    return GatedAction(
        "defender.isolate_host",
        enabled=enabled,
        audit=AuditLog(str(tmp_path / "a.log")),
        token_store=TokenStore(str(tmp_path / "pending")),
        approvals=ApprovalStore(str(tmp_path / "gating")),
        confirm_mode=confirm_mode,
    )


# ── TokenStore lifecycle ──────────────────────────────────────────────
def test_token_issue_then_consume_succeeds_once(tmp_path):
    store = TokenStore(str(tmp_path / "pending"))
    tok = store.issue("defender.isolate_host", "web-01")
    assert store.consume("defender.isolate_host", "web-01", tok) is True
    # single-use: second consume fails
    assert store.consume("defender.isolate_host", "web-01", tok) is False


def test_token_rejected_for_wrong_target(tmp_path):
    store = TokenStore(str(tmp_path / "pending"))
    tok = store.issue("defender.isolate_host", "web-01")
    assert store.consume("defender.isolate_host", "web-02", tok) is False


def test_wrong_target_attempt_burns_token(tmp_path):
    # A consume attempt against the wrong target must still burn the token,
    # so it cannot then be replayed against the correct target.
    store = TokenStore(str(tmp_path / "pending"))
    tok = store.issue("defender.isolate_host", "web-01")
    assert store.consume("defender.isolate_host", "web-99", tok) is False  # wrong target
    assert store.consume("defender.isolate_host", "web-01", tok) is False  # now dead


def test_token_rejected_for_wrong_action(tmp_path):
    store = TokenStore(str(tmp_path / "pending"))
    tok = store.issue("defender.isolate_host", "web-01")
    assert store.consume("defender.release_host", "web-01", tok) is False


def test_expired_token_rejected(tmp_path):
    store = TokenStore(str(tmp_path / "pending"))
    tok = store.issue("defender.isolate_host", "web-01", ttl_s=-1)  # already expired
    assert store.consume("defender.isolate_host", "web-01", tok) is False


def test_expired_records_are_swept(tmp_path):
    store = TokenStore(str(tmp_path / "pending"))
    store.issue("defender.isolate_host", "web-01", ttl_s=-1)  # already expired
    pending_dir = tmp_path / "pending"
    assert len(list(pending_dir.glob("*.json"))) == 1
    # Issuing again should sweep the expired record before writing the new one.
    store.issue("defender.isolate_host", "web-02")
    assert len(list(pending_dir.glob("*.json"))) == 1


def test_token_consume_lost_claim_returns_false(tmp_path):
    # Simulates a lost race: the record file vanishes (e.g. a concurrent
    # claimant) between the is_file() check and the atomic unlink.
    store = TokenStore(str(tmp_path / "pending"))
    tok = store.issue("defender.isolate_host", "web-01")
    record_path = store.dir / f"{store._hash(tok)}.json"
    record_path.unlink()
    assert store.consume("defender.isolate_host", "web-01", tok) is False


def test_only_hash_persisted_never_plaintext(tmp_path):
    store = TokenStore(str(tmp_path / "pending"))
    tok = store.issue("defender.isolate_host", "web-01")
    on_disk = (tmp_path / "pending").read_text() if (tmp_path / "pending").is_file() else ""
    for f in (tmp_path / "pending").glob("*"):
        on_disk += f.read_text() + f.name
    assert tok not in on_disk


# ── GatedAction gate ──────────────────────────────────────────────────
def test_denied_when_disabled(tmp_path):
    g = _gate(tmp_path, enabled=False)
    tok = g.token_store.issue("defender.isolate_host", "web-01")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token=tok, run=lambda: "done")


def test_denied_without_token(tmp_path):
    g = _gate(tmp_path, enabled=True)
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token="", run=lambda: "done")


def test_denied_with_invalid_token(tmp_path):
    g = _gate(tmp_path, enabled=True)
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token="not-a-real-token", run=lambda: "done")


def test_executes_and_audits(tmp_path):
    log = tmp_path / "a.log"
    g = GatedAction(
        "defender.isolate_host",
        enabled=True,
        audit=AuditLog(str(log)),
        token_store=TokenStore(str(tmp_path / "pending")),
    )
    tok = g.token_store.issue("defender.isolate_host", "web-01")
    result = g.execute(target="web-01", actor="james", token=tok, run=lambda: "isolated")
    assert result == "isolated"
    entry = json.loads(log.read_text().strip())
    assert entry["action"] == "defender.isolate_host"
    assert entry["target"] == "web-01"
    assert tok not in log.read_text()  # plaintext token must never be persisted


@pytest.mark.asyncio
async def test_execute_async_runs_and_audits(tmp_path):
    log = tmp_path / "a.log"
    g = GatedAction(
        "defender.isolate_host",
        enabled=True,
        audit=AuditLog(str(log)),
        token_store=TokenStore(str(tmp_path / "pending")),
    )
    tok = g.token_store.issue("defender.isolate_host", "web-01")

    async def _run():
        return {"id": "action-1"}

    result = await g.execute_async(target="web-01", actor="james", token=tok, run=_run)
    assert result == {"id": "action-1"}
    assert json.loads(log.read_text().strip())["action"] == "defender.isolate_host"


@pytest.mark.asyncio
async def test_execute_async_denied_without_token(tmp_path):
    g = _gate(tmp_path, enabled=True)

    async def _run():
        return "done"

    with pytest.raises(GateDenied):
        await g.execute_async(target="web-01", actor="james", token="", run=_run)


# ── gating_dir resolution ─────────────────────────────────────────────
def test_gating_dir_env_override(monkeypatch, tmp_path):
    monkeypatch.setenv("F0_GATING_DIR", str(tmp_path / "g"))
    assert gating_dir() == tmp_path / "g"


def test_gating_dir_defaults_to_home(monkeypatch):
    monkeypatch.delenv("F0_GATING_DIR", raising=False)
    assert gating_dir().name == "gating"
    assert gating_dir().parent.name == ".f0sectools"


def test_gating_dir_expands_tilde(monkeypatch):
    monkeypatch.setenv("F0_GATING_DIR", "~/x-gating-test")
    assert gating_dir() == Path.home() / "x-gating-test"


def test_default_stores_anchor_on_gating_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("F0_GATING_DIR", str(tmp_path / "g"))
    assert TokenStore().dir == tmp_path / "g" / "tokens"
    assert AuditLog().path == tmp_path / "g" / "audit.log"
    assert ApprovalStore().requests == tmp_path / "g" / "requests"


def test_explicit_store_paths_expand_tilde():
    assert AuditLog("~/x-audit-test.log").path == Path.home() / "x-audit-test.log"
    assert TokenStore("~/x-tokens-test").dir == Path.home() / "x-tokens-test"
    assert ApprovalStore("~/x-gating-test").requests == Path.home() / "x-gating-test" / "requests"


# ── ApprovalStore lifecycle ───────────────────────────────────────────
def _approvals(tmp_path) -> ApprovalStore:
    return ApprovalStore(str(tmp_path / "gating"))


def test_approve_then_consume_succeeds_once(tmp_path):
    s = _approvals(tmp_path)
    s.approve("projectachilles.run_test", "uuid@host")
    assert s.consume("projectachilles.run_test", "uuid@host") is True
    assert s.consume("projectachilles.run_test", "uuid@host") is False  # single-use


def test_consume_rejected_for_wrong_target(tmp_path):
    s = _approvals(tmp_path)
    s.approve("projectachilles.run_test", "uuid@host-a")
    assert s.consume("projectachilles.run_test", "uuid@host-b") is False
    # the approval for host-a is still intact (different key, nothing burned)
    assert s.consume("projectachilles.run_test", "uuid@host-a") is True


def test_expired_approval_rejected_and_swept(tmp_path):
    s = _approvals(tmp_path)
    s.approve("a.b", "t", ttl_s=-1)
    assert s.has_approval("a.b", "t") is False
    assert s.consume("a.b", "t") is False
    assert list(s.approvals.glob("*.json")) == []  # swept


def test_has_approval_does_not_consume(tmp_path):
    s = _approvals(tmp_path)
    s.approve("a.b", "t")
    assert s.has_approval("a.b", "t") is True
    assert s.has_approval("a.b", "t") is True   # still there
    assert s.consume("a.b", "t") is True


def test_record_request_idempotent_and_listed(tmp_path):
    s = _approvals(tmp_path)
    s.record_request("a.b", "t")
    s.record_request("a.b", "t")  # refresh, not duplicate
    pending = s.list_pending()
    assert len(pending) == 1
    assert pending[0]["action"] == "a.b"
    assert pending[0]["target"] == "t"


def test_expired_request_not_listed(tmp_path):
    s = _approvals(tmp_path)
    s.record_request("a.b", "t", ttl_s=-1)
    assert s.list_pending() == []


def test_approve_clears_the_request(tmp_path):
    s = _approvals(tmp_path)
    s.record_request("a.b", "t")
    s.approve("a.b", "t")
    assert s.list_pending() == []
    assert s.has_approval("a.b", "t") is True


def test_deny_removes_request_without_approving(tmp_path):
    s = _approvals(tmp_path)
    s.record_request("a.b", "t")
    s.deny("a.b", "t")
    assert s.list_pending() == []
    assert s.has_approval("a.b", "t") is False


def test_approval_consume_lost_claim_returns_false(tmp_path):
    # Simulates a lost race: the approval file vanishes (e.g. a concurrent
    # claimant) between the is_file() check and the atomic unlink.
    s = _approvals(tmp_path)
    s.approve("a.b", "t")
    record_path = s.approvals / f"{ApprovalStore._key('a.b', 't')}.json"
    record_path.unlink()
    assert s.consume("a.b", "t") is False


def test_requests_are_not_authorization(tmp_path):
    s = _approvals(tmp_path)
    s.record_request("a.b", "t")
    assert s.has_approval("a.b", "t") is False
    assert s.consume("a.b", "t") is False


# ── GatedAction approval path ────────────────────────────────────────
def test_no_token_with_approval_executes_and_audits_method(tmp_path):
    g = _gate(tmp_path, enabled=True)
    g.approvals.approve("defender.isolate_host", "web-01")
    result = g.execute(target="web-01", actor="james", token=None, run=lambda: "ok")
    assert result == "ok"
    entry = json.loads((tmp_path / "a.log").read_text().strip())
    assert entry["method"] == "approval"
    assert entry["token_ref"]  # approval key prefix, non-empty
    # single-use: same call again is denied
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token=None, run=lambda: "ok")


def test_approval_cannot_bypass_disabled_flag(tmp_path):
    g = _gate(tmp_path, enabled=False)
    g.approvals.approve("defender.isolate_host", "web-01")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token=None, run=lambda: "ok")
    # flag check is OUTERMOST: the approval must not have been consumed
    assert g.approvals.has_approval("defender.isolate_host", "web-01") is True


def test_approval_for_other_target_denied(tmp_path):
    g = _gate(tmp_path, enabled=True)
    g.approvals.approve("defender.isolate_host", "web-02")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token=None, run=lambda: "ok")


def test_token_path_still_audits_method_token(tmp_path):
    g = _gate(tmp_path, enabled=True)
    tok = g.token_store.issue("defender.isolate_host", "web-01")
    g.execute(target="web-01", actor="james", token=tok, run=lambda: "ok")
    entry = json.loads((tmp_path / "a.log").read_text().strip())
    assert entry["method"] == "token"


def test_supplied_token_takes_precedence_and_bad_token_denies(tmp_path):
    # A bad token must deny even when an approval exists — no silent fallback
    # from an explicitly-supplied (wrong) credential.
    g = _gate(tmp_path, enabled=True)
    g.approvals.approve("defender.isolate_host", "web-01")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token="nope", run=lambda: "ok")
    assert g.approvals.has_approval("defender.isolate_host", "web-01") is True


def test_gate_helpers_delegate(tmp_path):
    g = _gate(tmp_path, enabled=True)
    assert g.has_approval("web-01") is False
    g.record_request("web-01")
    assert g.approvals.list_pending()[0]["target"] == "web-01"
    g.approvals.approve("defender.isolate_host", "web-01")
    assert g.has_approval("web-01") is True


# ── chat-confirm mode ─────────────────────────────────────────────────
def test_chat_mode_target_echo_executes_and_audits(tmp_path):
    g = _gate(tmp_path, enabled=True, confirm_mode="chat")
    result = g.execute(
        target="web-01", actor="james", token="web-01", run=lambda: "ok"
    )
    assert result == "ok"
    entry = json.loads((tmp_path / "a.log").read_text().strip())
    assert entry["method"] == "chat-confirm"
    assert entry["token_ref"]  # action|target key prefix, non-empty


def test_chat_mode_wrong_echo_denied(tmp_path):
    g = _gate(tmp_path, enabled=True, confirm_mode="chat")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token="web-99", run=lambda: "ok")


def test_chat_mode_still_accepts_a_valid_token(tmp_path):
    # chat-confirm is additive: the token path must still work in chat mode.
    g = _gate(tmp_path, enabled=True, confirm_mode="chat")
    tok = g.token_store.issue("defender.isolate_host", "web-01")
    g.execute(target="web-01", actor="james", token=tok, run=lambda: "ok")
    entry = json.loads((tmp_path / "a.log").read_text().strip())
    assert entry["method"] == "token"


def test_target_echo_rejected_in_token_mode(tmp_path):
    # No cross-mode leak: passing the target as the "token" in token mode
    # falls through to TokenStore.consume and denies.
    g = _gate(tmp_path, enabled=True, confirm_mode="token")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token="web-01", run=lambda: "ok")


def test_chat_mode_flag_off_denies_even_with_echo(tmp_path):
    g = _gate(tmp_path, enabled=False, confirm_mode="chat")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token="web-01", run=lambda: "ok")


def test_chat_mode_no_token_still_returns_intent_path(tmp_path):
    # With neither token nor echo, chat mode denies exactly like token mode
    # (the tool short-circuit returns intent before calling execute).
    g = _gate(tmp_path, enabled=True, confirm_mode="chat")
    with pytest.raises(GateDenied):
        g.execute(target="web-01", actor="james", token=None, run=lambda: "ok")


def test_chat_mode_empty_target_and_token_denied(tmp_path):
    # Defense-in-depth: an empty target must never auto-authorize, even if a
    # future caller wires an empty confirmation_token through unchanged.
    g = _gate(tmp_path, enabled=True, confirm_mode="chat")
    with pytest.raises(GateDenied):
        g.execute(target="", actor="james", token="", run=lambda: "ok")


# ── audit-write failure must not look like "the write did not happen" ──
def test_audit_failure_reports_that_the_action_already_executed(tmp_path):
    """Rule 8. The platform call runs before the audit record can describe it,
    so this window cannot be designed away — only reported honestly. A generic
    failure here would invite a retry, and in chat-confirm mode the token is
    not single-use, so the retry would execute the action a second time."""
    ran = []
    g = GatedAction(
        "defender.isolate_host",
        enabled=True,
        audit=AuditLog(str(tmp_path / "a.log")),
        token_store=TokenStore(str(tmp_path / "pending")),
    )
    tok = g.token_store.issue("defender.isolate_host", "web-01")

    def boom(*a, **k):
        raise OSError("read-only file system")

    g.audit.record = boom  # type: ignore[method-assign]
    with pytest.raises(AuditWriteFailed) as e:
        g.execute(target="web-01", actor="james", token=tok, run=lambda: ran.append("x"))

    assert ran == ["x"], "the platform call really did run"
    assert getattr(e.value, "action_executed", False) is True
    assert "web-01" in str(e.value)


# ── cloud model boundary ──────────────────────────────────────────────
def test_cloud_refuses_a_valid_token_and_leaves_it_valid(tmp_path, monkeypatch):
    g = _gate(tmp_path, enabled=True)
    tok = g.token_store.issue(g.name, "dev-1")
    ran = []
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with pytest.raises(CloudBoundaryDenied):
        g.execute(target="dev-1", actor="a", token=tok, run=lambda: ran.append(1))
    assert ran == []
    assert not (tmp_path / "a.log").exists()
    monkeypatch.delenv("F0_MODEL_BOUNDARY")
    assert g.token_store.consume(g.name, "dev-1", tok) is True  # not burned


def test_cloud_refuses_a_stored_approval_and_leaves_it(tmp_path, monkeypatch):
    g = _gate(tmp_path, enabled=True)
    g.approvals.approve(g.name, "dev-1")
    ran = []
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with pytest.raises(CloudBoundaryDenied):
        g.execute(target="dev-1", actor="a", token=None, run=lambda: ran.append(1))
    assert ran == []
    assert not (tmp_path / "a.log").exists()
    assert g.has_approval("dev-1") is True
    monkeypatch.delenv("F0_MODEL_BOUNDARY")
    assert g.approvals.consume(g.name, "dev-1") is True


def test_cloud_refuses_chat_confirm(tmp_path, monkeypatch):
    g = _gate(tmp_path, enabled=True, confirm_mode="chat")
    ran = []
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with pytest.raises(CloudBoundaryDenied):
        g.execute(target="dev-1", actor="a", token="dev-1", run=lambda: ran.append(1))
    assert ran == []
    assert not (tmp_path / "a.log").exists()


def test_cloud_refusal_takes_precedence_over_the_disabled_message(tmp_path, monkeypatch):
    g = _gate(tmp_path, enabled=False)
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with pytest.raises(CloudBoundaryDenied) as exc:
        g.execute(target="dev-1", actor="a", token=None, run=lambda: None)
    assert "disabled" not in str(exc.value)
    assert isinstance(exc.value, GateDenied)


@pytest.mark.parametrize("value", ["cloud", "off"])
def test_cloud_denial_message_is_true_for_any_non_local_value(tmp_path, monkeypatch, value):
    g = _gate(tmp_path, enabled=True)
    monkeypatch.setenv("F0_MODEL_BOUNDARY", value)
    with pytest.raises(CloudBoundaryDenied) as exc:
        g.execute(target="dev-1", actor="a", token=None, run=lambda: None)
    assert "F0_MODEL_BOUNDARY=cloud" not in str(exc.value)
    assert "(F0_MODEL_BOUNDARY is set to a value other than local)" in str(exc.value)


def test_cloud_refusal_keeps_the_effective_mode_for_any_non_local_value(monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "off")
    f = cloud_refusal("defender", "defender.isolate_host")
    assert f is not None
    assert [(e.key, e.value) for e in f.evidence] == [("model_boundary", "cloud")]


@pytest.mark.asyncio
async def test_cloud_refuses_execute_async(tmp_path, monkeypatch):
    g = _gate(tmp_path, enabled=True)
    tok = g.token_store.issue(g.name, "dev-1")
    ran = []

    async def _run():
        ran.append(1)

    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with pytest.raises(CloudBoundaryDenied):
        await g.execute_async(target="dev-1", actor="a", token=tok, run=_run)
    assert ran == []
    assert not (tmp_path / "a.log").exists()
    monkeypatch.delenv("F0_MODEL_BOUNDARY")
    assert g.token_store.consume(g.name, "dev-1", tok) is True


def test_cloud_refusal_is_none_when_local(monkeypatch):
    assert cloud_refusal("defender", "defender.isolate_host") is None
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "local")
    assert cloud_refusal("defender", "defender.isolate_host") is None


def test_cloud_refusal_finding(monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    f = cloud_refusal("defender", "defender.isolate_host")
    assert f is not None
    assert f.source == "defender" and f.finding_type is FindingType.action
    assert f.severity is Severity.info
    assert f.title == (
        "Action defender.isolate_host not taken: gated writes are refused "
        "while tool results go to a hosted model"
    )
    assert [(e.key, e.value) for e in f.evidence] == [("model_boundary", "cloud")]
    assert f.entity is None
    assert f.recommended_action is not None
    assert f.recommended_action.gated_action == "defender.isolate_host"
    assert f.recommended_action.confidence == "high"
    assert "ALLOW_WRITE" not in f.recommended_action.summary
    assert "do not retry" in f.recommended_action.summary.lower()


# ── drift guard: gated tools ask the cloud boundary first ───────────────

_REPO = Path(__file__).resolve().parents[2]
_TOOL_FILES = sorted(_REPO.glob("servers/*/*/tools.py"))


def _calls_attr(node, attr):
    return any(
        isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == attr
        for n in ast.walk(node)
    )


def _starts_with_cloud_check(fn):
    body = list(fn.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]  # docstring
    if not body or not isinstance(body[0], ast.If):
        return False
    return any(
        isinstance(n, ast.Call) and getattr(n.func, "id", "") == "cloud_refusal"
        for n in ast.walk(body[0].test)
    )


def _requesting_functions(path):
    return _gated_functions(path.read_text())


def _gated_functions(source):
    """Functions that record a request or execute a gate: ``x.record_request()``,
    ``x.execute_async()`` or ``gate.execute()``."""
    tree = ast.parse(source)
    return [
        n for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
        and (
            _calls_attr(n, "record_request")
            or _calls_attr(n, "execute_async")
            or _calls_gate_execute(n)
        )
    ]


def _calls_gate_execute(node):
    return any(
        isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "execute"
        and isinstance(n.func.value, ast.Name)
        and n.func.value.id == "gate"
        for n in ast.walk(node)
    )


@pytest.mark.parametrize(
    ("source", "gated"),
    [
        ("async def f(gate):\n    gate.record_request('t')\n", ["f"]),
        ("async def f(gate):\n    await gate.execute_async(target='t')\n", ["f"]),
        ("async def f(g):\n    await g.execute_async(target='t')\n", ["f"]),
        ("def f(gate):\n    gate.execute(target='t')\n", ["f"]),
        ("def f(org):\n    Search(org).execute('q')\n", []),
        ("def f(cursor):\n    cursor.execute('q')\n", []),
    ],
    ids=["record_request", "gate.execute_async", "other.execute_async", "gate.execute",
         "call.execute", "other.execute"],
)
def test_the_guard_recognises_every_way_to_reach_a_gate(source, gated):
    assert [f.name for f in _gated_functions(source)] == gated


@pytest.mark.parametrize("tools_file", _TOOL_FILES, ids=lambda p: p.parts[-3])
def test_every_function_that_records_a_request_checks_cloud_first(tools_file):
    bad = [f.name for f in _requesting_functions(tools_file) if not _starts_with_cloud_check(f)]
    assert bad == [], f"must begin with `if cloud_refusal(...)`: {bad}"


@pytest.mark.parametrize(
    ("server", "expected"), [("defender-mcp", 1), ("projectachilles-actions-mcp", 4)]
)
def test_the_cloud_first_guard_is_not_vacuous(server, expected):
    path = next(p for p in _TOOL_FILES if p.parts[-3] == server)
    assert len(_requesting_functions(path)) == expected
