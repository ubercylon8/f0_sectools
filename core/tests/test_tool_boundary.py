"""No exception may leave a tool unredacted (Critical Rules 3 and 4)."""
import ast
import asyncio
import os
import pathlib
import subprocess
import sys

import pytest
from f0_sectools_core.redaction.boundary import (
    MAX_ERROR_CHARS,
    guarded_tool,
    unexpected_error_finding,
)
from f0_sectools_core.redaction.patterns import REDACTED
from f0_sectools_core.reports.sections import DEGRADATION_MARKERS

REPO = pathlib.Path(__file__).resolve().parents[2]


async def test_unmapped_exception_becomes_a_finding_instead_of_raising():
    @guarded_tool("sentinel")
    async def tool():
        raise ConnectionError("failed to resolve internal-host.example")

    out = await tool()
    assert len(out) == 1
    assert out[0]["source"] == "sentinel"
    assert out[0]["finding_type"] == "posture"
    assert "ConnectionError" in out[0]["title"]


async def test_guard_is_transparent_when_nothing_raises():
    @guarded_tool("sentinel")
    async def tool():
        return [{"ok": True}]

    assert await tool() == [{"ok": True}]


async def test_error_text_is_redacted():
    """An error path is an output path: Critical Rule 3 applies to it too."""

    @guarded_tool("defender")
    async def tool():
        raise RuntimeError("upstream rejected Bearer abcdefghijklmnop1234567890")

    out = await tool()
    blob = str(out[0])
    assert "abcdefghijklmnop1234567890" not in blob
    assert REDACTED in blob


async def test_long_error_is_truncated():
    """An exception can carry a whole HTTP body; bounded output is a repo rule."""

    @guarded_tool("tenable")
    async def tool():
        raise RuntimeError("x" * 5000)

    finding = (await tool())[0]
    err = next(e for e in finding["evidence"] if e["key"] == "error")
    assert len(err["value"]) <= MAX_ERROR_CHARS + 1  # +1 for the ellipsis
    assert err["value"].endswith("…")


async def test_cancellation_still_propagates():
    """Catching BaseException would stop a shutting-down server from shutting down."""

    @guarded_tool("entra")
    async def tool():
        raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await tool()


def test_title_is_a_report_degradation_marker():
    """A transport failure must render as 'not assessed', not as a security finding."""
    f = unexpected_error_finding("purview", "get_dlp_summary", TimeoutError("slow"))
    assert any(m in f.title for m in DEGRADATION_MARKERS)


def test_guard_preserves_the_wrapped_identity():
    """MCP derives tool name/description from the function; the guard must be invisible."""

    @guarded_tool("intune")
    async def list_managed_devices():
        """Original docstring."""

    assert list_managed_devices.__name__ == "list_managed_devices"
    assert list_managed_devices.__doc__ == "Original docstring."


def _tool_decorators(path):
    """(function name, [decorator nodes]) for every @mcp.tool() in a server module."""
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.AsyncFunctionDef) and any(
            isinstance(d, ast.Call) and getattr(d.func, "attr", "") == "tool"
            for d in node.decorator_list
        ):
            yield node.name, node.decorator_list


@pytest.mark.parametrize(
    "server", sorted(REPO.glob("servers/*/*/server.py")), ids=lambda p: p.parts[-3]
)
def test_every_registered_tool_is_guarded(server):
    """Drift guard: a new tool -- or a new server -- cannot silently skip the boundary."""
    sources = set()
    unguarded = []
    for name, decorators in _tool_decorators(server):
        guards = [
            d for d in decorators
            if isinstance(d, ast.Call) and getattr(d.func, "id", "") == "guarded_tool"
        ]
        if not guards:
            unguarded.append(name)
            continue
        sources.update(
            a.value for g in guards for a in g.args if isinstance(a, ast.Constant)
        )
    assert unguarded == [], f"tools missing @guarded_tool: {unguarded}"
    assert len(sources) == 1, f"one server must report one source, got {sources}"
    assert sources.pop(), "guarded_tool source must be a non-empty string"


async def test_a_write_that_executed_but_failed_to_audit_is_not_a_degradation():
    """Rule 8. The gated write runs, THEN the audit record is written. If the
    audit throws, a generic "temporarily unavailable" finding says nothing
    happened — while the live platform change already happened. In chat-confirm
    mode the token is not single-use, so a model that retries re-executes."""

    class Executed(RuntimeError):
        action_executed = True

    @guarded_tool("projectachilles")
    async def run_test():
        raise Executed("audit trail write failed")

    out = (await run_test())[0]
    assert out["severity"] == "high"
    assert "temporarily unavailable" not in out["title"], "must not read as a degradation"
    assert not any(m in out["title"] for m in DEGRADATION_MARKERS)
    assert "executed" in out["title"].lower()
    assert "not retry" in str(out).lower()


# --- cloud model boundary: every result is logged before it is returned ------

import hashlib  # noqa: E402
import json  # noqa: E402

from f0_sectools_core.egress.log import canonical_payload  # noqa: E402

_OUT = [{"title": "module-level result"}]


def _lines(directory):
    return [json.loads(x) for x in (directory / "egress.log").read_text().splitlines()]


async def test_local_returns_the_same_object_and_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_EGRESS_DIR", str(tmp_path / "e"))

    @guarded_tool("defender")
    async def tool():
        return _OUT

    assert (await tool()) is _OUT
    assert not (tmp_path / "e").exists()


async def test_cloud_logs_one_line_matching_the_returned_payload(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    monkeypatch.setenv("F0_EGRESS_DIR", str(tmp_path / "e"))

    @guarded_tool("defender")
    async def list_things(limit: int = 5, name: str = ""):
        return [{"title": "thing"}]

    result = await list_things(7, name="x")
    lines = _lines(tmp_path / "e")
    assert len(lines) == 1
    line = lines[0]
    assert line["server"] == "defender"
    assert line["tool"] == "list_things"
    assert line["args"] == {"limit": 7, "name": "x"}
    assert line["sha256"] == hashlib.sha256(canonical_payload(result)).hexdigest()
    assert line["findings"] == len(result)


async def test_cloud_logs_the_error_finding_too(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    monkeypatch.setenv("F0_EGRESS_DIR", str(tmp_path / "e"))

    @guarded_tool("entra")
    async def tool():
        raise RuntimeError("boom")

    result = await tool()
    assert "temporarily unavailable" in result[0]["title"]
    lines = _lines(tmp_path / "e")
    assert len(lines) == 1
    assert lines[0]["sha256"] == hashlib.sha256(canonical_payload(result)).hexdigest()


def _assert_withheld(result):
    assert len(result) == 1
    assert "SECRET-HOST-01" not in json.dumps(result)
    assert "temporarily unavailable" in result[0]["title"]
    assert "withheld" in result[0]["title"]
    assert [e["key"] for e in result[0]["evidence"]] == ["error_type"]


async def test_cloud_withholds_the_result_when_the_log_cannot_be_written(
    tmp_path, monkeypatch
):
    blocker = tmp_path / "afile"
    blocker.write_text("not a directory")
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    monkeypatch.setenv("F0_EGRESS_DIR", str(blocker))

    @guarded_tool("defender")
    async def tool():
        return [{"title": "SECRET-HOST-01"}]

    _assert_withheld(await tool())


async def test_cloud_withholds_when_only_the_payload_store_fails(tmp_path, monkeypatch):
    egress = tmp_path / "e"
    egress.mkdir()
    (egress / "payloads").write_text("a file where the store directory belongs")
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    monkeypatch.setenv("F0_EGRESS_DIR", str(egress))
    monkeypatch.setenv("F0_EGRESS_LOG_PAYLOAD", "true")

    @guarded_tool("defender")
    async def tool():
        return [{"title": "SECRET-HOST-01"}]

    _assert_withheld(await tool())
    assert not (egress / "egress.log").exists()


async def test_cloud_withholds_when_the_log_line_is_written_short(tmp_path, monkeypatch):
    """A full disk cuts the line mid-JSON; that line does not count as logged."""
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    monkeypatch.setenv("F0_EGRESS_DIR", str(tmp_path / "e"))
    real = os.write

    def short(fd, data):
        data = bytes(data)
        return real(fd, data[:-1]) if len(data) > 1 else 0

    @guarded_tool("defender")
    async def tool():
        return [{"title": "SECRET-HOST-01"}]

    monkeypatch.setattr(os, "write", short)
    result = await tool()
    monkeypatch.setattr(os, "write", real)
    _assert_withheld(result)


async def test_cloud_logs_a_call_made_through_the_mcp_server(tmp_path, monkeypatch):
    """The real path: the SDK binds the client's keyword arguments and calls the
    wrapper beneath @mcp.tool(); exactly one line records that call."""
    from mcp.server import MCPServer

    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    monkeypatch.setenv("F0_EGRESS_DIR", str(tmp_path / "e"))
    mcp = MCPServer("f0-test")
    returned = [{"title": "fixed finding", "severity": "info"}]

    @mcp.tool()
    @guarded_tool("defender")
    async def list_things(limit: int = 5, name: str = "") -> list[dict]:
        """List things."""
        return returned

    result = await mcp.call_tool("list_things", {"limit": 3, "name": "web-01"})
    assert not result.is_error
    lines = _lines(tmp_path / "e")
    assert len(lines) == 1
    assert lines[0]["tool"] == "list_things"
    assert lines[0]["args"] == {"limit": 3, "name": "web-01"}
    assert lines[0]["sha256"] == hashlib.sha256(canonical_payload(returned)).hexdigest()


async def test_cancellation_still_propagates_in_cloud(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    monkeypatch.setenv("F0_EGRESS_DIR", str(tmp_path / "e"))

    @guarded_tool("entra")
    async def tool():
        raise asyncio.CancelledError()

    with pytest.raises(asyncio.CancelledError):
        await tool()
    assert not (tmp_path / "e" / "egress.log").exists()


@pytest.mark.parametrize(
    "server", sorted(REPO.glob("servers/*/*/server.py")), ids=lambda p: p.parts[-3]
)
def test_every_server_main_announces_the_boundary(server):
    """main() starts with announce_boundary("<source>"), then runs mcp.run()."""
    tree = ast.parse(server.read_text())
    mains = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "main"]
    assert len(mains) == 1
    body = mains[0].body
    first = body[0]
    assert isinstance(first, ast.Expr) and isinstance(first.value, ast.Call)
    call = first.value
    assert isinstance(call.func, ast.Name) and call.func.id == "announce_boundary"
    assert len(call.args) == 1 and not call.keywords
    assert isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str)

    def is_mcp_run(stmt):
        return (
            isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Call)
            and isinstance(stmt.value.func, ast.Attribute)
            and stmt.value.func.attr == "run"
            and isinstance(stmt.value.func.value, ast.Name)
            and stmt.value.func.value.id == "mcp"
        )

    assert any(is_mcp_run(s) for s in body[1:])


def test_importing_a_server_in_cloud_prints_nothing(tmp_path):
    env = {**os.environ, "F0_MODEL_BOUNDARY": "cloud", "F0_EGRESS_DIR": str(tmp_path)}
    r = subprocess.run(
        [sys.executable, "-c", "import f0_tenable_mcp.server"],
        env=env, capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 0 and r.stderr == "" and r.stdout == ""
    assert list(tmp_path.iterdir()) == []
