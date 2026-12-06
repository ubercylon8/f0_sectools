"""Tests for the eval harness — scoring, schema conversion, and the model client.

These run with NO local model: the OpenAI-compatible endpoint is mocked, and the
suite runner is exercised with a fake client.
"""
from __future__ import annotations

from dataclasses import dataclass
from unittest.mock import AsyncMock

import httpx
import pytest
import respx

from evals.run import (
    AllCallsFailed,
    ModelClient,
    SuiteUnusable,
    ToolCall,
    assert_suite_usable,
    build_openai_tools,
    run_suite,
    score_task,
)


@dataclass
class _FakeTool:
    name: str
    description: str
    input_schema: dict


def test_build_openai_tools_shape():
    tools = build_openai_tools(
        [_FakeTool("list_incidents", "List incidents", {"type": "object", "properties": {}})]
    )
    assert tools[0]["type"] == "function"
    assert tools[0]["function"]["name"] == "list_incidents"
    assert tools[0]["function"]["parameters"]["type"] == "object"


def test_score_task_tool_and_args():
    task = {"prompt": "x", "expect_tool": "list_incidents", "expect_args": {"severity_min": "high"}}
    good = score_task(task, ToolCall("list_incidents", {"severity_min": "high"}))
    assert good["tool_correct"] and good["args_correct"]

    wrong_tool = score_task(task, ToolCall("list_alerts", {"severity_min": "high"}))
    assert not wrong_tool["tool_correct"] and not wrong_tool["args_correct"]

    wrong_args = score_task(task, ToolCall("list_incidents", {"severity_min": "low"}))
    assert wrong_args["tool_correct"] and not wrong_args["args_correct"]


def test_score_task_contains_and_no_call():
    task = {"prompt": "x", "expect_tool": "run_hunting_query",
            "expect_args_contains": {"kql": "DeviceProcessEvents"}}
    hit = score_task(task, ToolCall("run_hunting_query", {"kql": "DeviceProcessEvents | take 5"}))
    assert hit["args_correct"]
    miss = score_task(task, ToolCall("run_hunting_query", {"kql": "DeviceLogonEvents"}))
    assert miss["tool_correct"] and not miss["args_correct"]
    assert score_task(task, None) == {"tool_correct": False, "args_correct": False, "called": None}


@pytest.mark.asyncio
async def test_model_client_parses_tool_call():
    with respx.mock as router:
        router.post("http://local/v1/chat/completions").mock(
            return_value=httpx.Response(
                200,
                json={"choices": [{"message": {"tool_calls": [
                    {"function": {"name": "list_incidents",
                                  "arguments": '{"severity_min": "high"}'}}
                ]}}]},
            )
        )
        async with ModelClient("http://local/v1", "test-model") as client:
            call = await client.call("show high incidents", tools=[])
    assert call.name == "list_incidents"
    assert call.args == {"severity_min": "high"}


_OK = httpx.Response(200, json={"choices": [{"message": {"tool_calls": [
    {"function": {"name": "list_incidents", "arguments": "{}"}}]}}]})


@pytest.mark.asyncio
async def test_model_client_retries_transient_transport_error(monkeypatch):
    # A transient connection blip (common over a long sequential sweep) must be
    # retried, not crash the whole run.
    monkeypatch.setattr("evals.run.asyncio.sleep", AsyncMock())
    with respx.mock as router:
        router.post("http://local/v1/chat/completions").mock(
            side_effect=[httpx.ConnectError("transient blip"), _OK]
        )
        async with ModelClient("http://local/v1", "m", timeout=1.0) as client:
            call = await client.call("x", tools=[])
    assert call.name == "list_incidents"


@pytest.mark.asyncio
async def test_model_client_retries_5xx_then_succeeds(monkeypatch):
    # A 5xx (Ollama overloaded) is retried like a transport blip.
    monkeypatch.setattr("evals.run.asyncio.sleep", AsyncMock())
    with respx.mock as router:
        router.post("http://local/v1/chat/completions").mock(
            side_effect=[httpx.Response(503, json={"error": "overloaded"}), _OK]
        )
        async with ModelClient("http://local/v1", "m", timeout=1.0) as client:
            call = await client.call("x", tools=[])
    assert call.name == "list_incidents"


@pytest.mark.asyncio
async def test_model_client_4xx_raises_immediately_without_retry(monkeypatch):
    # A 4xx is a real client error — raise on the first attempt, no retry, no sleep.
    sleep_mock = AsyncMock()
    monkeypatch.setattr("evals.run.asyncio.sleep", sleep_mock)
    with respx.mock as router:
        route = router.post("http://local/v1/chat/completions").mock(
            return_value=httpx.Response(400, json={"error": "bad request"})
        )
        async with ModelClient("http://local/v1", "m", timeout=1.0) as client:
            with pytest.raises(httpx.HTTPStatusError):
                await client.call("x", tools=[])
    assert route.call_count == 1, "4xx must not be retried"
    sleep_mock.assert_not_awaited()  # 4xx must not back off


@pytest.mark.asyncio
async def test_model_client_raises_after_exhausting_retries(monkeypatch):
    monkeypatch.setattr("evals.run.asyncio.sleep", AsyncMock())
    with respx.mock as router:
        router.post("http://local/v1/chat/completions").mock(
            side_effect=httpx.ConnectError("always down")
        )
        async with ModelClient("http://local/v1", "m", timeout=1.0) as client:
            with pytest.raises(RuntimeError) as exc:
                await client.call("x", tools=[])
    # The failure must NAME itself. httpx.ReadTimeout stringifies to "", which
    # produced scorecard cells reading `error: ` with no cause — a 60s timeout
    # masquerading as an unexplained endpoint failure. The type is always carried.
    msg = str(exc.value)
    assert "ConnectError" in msg
    assert "model=m" in msg and "timeout=1.0" in msg
    assert isinstance(exc.value.__cause__, httpx.TransportError)  # cause preserved


@pytest.mark.asyncio
async def test_an_empty_exception_message_still_names_its_type(monkeypatch):
    monkeypatch.setattr("evals.run.asyncio.sleep", AsyncMock())
    with respx.mock as router:
        router.post("http://local/v1/chat/completions").mock(
            side_effect=httpx.ReadTimeout("")  # str() == "" — the real case
        )
        async with ModelClient("http://local/v1", "m", timeout=1.0) as client:
            with pytest.raises(RuntimeError) as exc:
                await client.call("x", tools=[])
    assert "ReadTimeout" in str(exc.value)
    assert "no message" in str(exc.value)


@pytest.mark.asyncio
async def test_model_client_no_tool_call_returns_none():
    with respx.mock as router:
        router.post("http://local/v1/chat/completions").mock(
            return_value=httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})
        )
        async with ModelClient("http://local/v1", "test-model") as client:
            call = await client.call("hello", tools=[])
    assert call is None


@pytest.mark.asyncio
async def test_run_suite_aggregates_rates():
    tasks = [
        {"prompt": "a", "expect_tool": "list_incidents", "expect_args": {"severity_min": "high"}},
        {"prompt": "b", "expect_tool": "get_secure_score"},
    ]

    class _FakeClient:
        async def call(self, prompt, tools):
            if prompt == "a":
                return ToolCall("list_incidents", {"severity_min": "high"})  # fully correct
            return ToolCall("list_alerts", {})  # wrong tool for task b

    report = await run_suite([], tasks, _FakeClient(), runs=2)
    assert report["overall_tool_rate"] == 0.5  # 1 of 2 tasks correct tool
    assert report["overall_args_rate"] == 0.5
    assert report["tasks"][0]["tool_rate"] == 1.0
    assert report["tasks"][1]["tool_rate"] == 0.0


# ---------- a serving problem must never be published as a score ----------

def _report(no_call_rate: float, n: int = 8) -> dict:
    return {
        "tasks": [{"prompt": f"p{i}", "calls": [None]} for i in range(n)],
        "overall_tool_rate": 0.0,
        "overall_args_rate": 0.0,
        "no_call_rate": no_call_rate,
        "schema_kb": 32.0,
        "tool_count": 51,
    }


def test_a_suite_with_no_tool_calls_at_all_is_unusable_not_zero():
    # Observed 2026-07-26: four models scored 0%/0% on the 51-tool composition
    # purely because Ollama served them with its 4096-token default num_ctx
    # while the schema alone is ~32 KB. Scoring that as 0% would publish a false
    # claim about the exact thesis the scorecard exists to test.
    with pytest.raises(SuiteUnusable) as exc:
        assert_suite_usable(_report(1.0), "gemma4:e4b")
    msg = str(exc.value)
    assert "gemma4:e4b" in msg
    assert "32.0 KB" in msg and "51" in msg      # actionable, not just "failed"
    assert "num_ctx" in msg                       # names the fix


def test_a_model_that_calls_the_wrong_tool_still_scores():
    # The distinction that matters: a model bad at SELECTION still calls
    # something. Only a model calling nothing at all signals a setup problem.
    assert_suite_usable(_report(0.0), "m")
    assert_suite_usable(_report(0.99), "m")   # even near-total silence scores


@pytest.mark.asyncio
async def test_run_suite_reports_the_silence_and_the_schema_size():
    class Mute:
        async def call(self, prompt, tools):
            return None

    tools = [{"type": "function", "function": {"name": "t", "parameters": {}}}]
    tasks = [{"prompt": "p", "expect_tool": "t"}, {"prompt": "q", "expect_tool": "t"}]
    rep = await run_suite(tools, tasks, Mute(), runs=1)
    assert rep["no_call_rate"] == 1.0
    assert rep["tool_count"] == 1
    assert rep["schema_kb"] > 0


@pytest.mark.asyncio
async def test_a_partially_silent_suite_is_still_scored():
    class Half:
        def __init__(self):
            self.n = 0

        async def call(self, prompt, tools):
            self.n += 1
            return ToolCall(name="t", args={}) if self.n % 2 else None

    tools = [{"type": "function", "function": {"name": "t", "parameters": {}}}]
    tasks = [{"prompt": f"p{i}", "expect_tool": "t"} for i in range(4)]
    rep = await run_suite(tools, tasks, Half(), runs=1)
    assert 0.0 < rep["no_call_rate"] < 1.0
    assert_suite_usable(rep, "m")  # must not raise


@pytest.mark.asyncio
async def test_a_malformed_200_names_the_model_and_endpoint():
    # A 200 whose body is not the expected shape would otherwise escape as a
    # bare KeyError with no hint of which model or endpoint produced it — the
    # same "failure that hides its cause" this module was fixed for.
    with respx.mock as router:
        router.post("http://local/v1/chat/completions").mock(
            return_value=httpx.Response(200, json={"unexpected": "shape"})
        )
        async with ModelClient("http://local/v1", "m", timeout=1.0) as client:
            with pytest.raises(RuntimeError) as exc:
                await client.call("x", tools=[])
    msg = str(exc.value)
    assert "KeyError" in msg
    assert "model=m" in msg and "http://local/v1" in msg
    assert isinstance(exc.value.__cause__, KeyError)


# ---------- one failed call must not abort the suite ----------

def _exhausted_retries() -> RuntimeError:
    # shaped as _post_chat raises it: RuntimeError from the last httpx error
    err = RuntimeError("ReadTimeout: no message (model=m, tools=0, timeout=180.0s)")
    err.__cause__ = httpx.ReadTimeout("")
    return err


def _three_tasks() -> list[dict]:
    return [{"prompt": p, "expect_tool": "t"} for p in ("a", "b", "c")]


class _FailsOnSecondCall:
    def __init__(self):
        self.n = 0

    async def call(self, prompt, tools):
        self.n += 1
        if self.n == 2:
            raise _exhausted_retries()
        return ToolCall("t", {})


@pytest.mark.asyncio
async def test_a_call_that_fails_after_retries_is_one_failed_attempt():
    rep = await run_suite([], _three_tasks(), _FailsOnSecondCall(), runs=2)
    first, second, third = rep["tasks"]
    assert first["runs"] == 2
    assert first["errors"] == 1
    assert first["calls"] == ["t", None]
    assert first["tool_rate"] == 0.5
    assert second["errors"] == 0 and second["tool_rate"] == 1.0
    assert third["errors"] == 0 and third["tool_rate"] == 1.0
    assert rep["errors"] == 1


@pytest.mark.asyncio
async def test_a_task_that_always_fails_scores_zero_and_counts_as_no_call():
    class Dead:
        async def call(self, prompt, tools):
            if prompt == "a":
                raise _exhausted_retries()
            return ToolCall("t", {})

    rep = await run_suite([], _three_tasks(), Dead(), runs=3)
    row = rep["tasks"][0]
    assert row["tool_rate"] == 0.0 and row["args_rate"] == 0.0
    assert row["errors"] == 3
    assert rep["errors"] == 3
    assert rep["no_call_rate"] == pytest.approx(1 / 3)


@pytest.mark.asyncio
async def test_the_report_shows_errors_only_when_there_are_some():
    from evals.run import format_report

    rep = await run_suite([], _three_tasks(), _FailsOnSecondCall(), runs=2)
    lines = format_report("defender", "m", rep).splitlines()
    err_lines = [ln for ln in lines if " err=1" in ln]
    assert len(err_lines) == 1 and err_lines[0].rstrip().endswith(" err=1")
    assert err_lines[0] == lines[3]  # the first task's line
    overall = next(i for i, ln in enumerate(lines) if "OVERALL" in ln)
    assert lines[overall + 1] == (
        "  errors: 1 call(s) failed after retries and were counted as failed runs"
    )

    class Fine:
        async def call(self, prompt, tools):
            return ToolCall("t", {})

    clean = format_report("defender", "m", await run_suite([], _three_tasks(), Fine(), runs=2))
    assert " err=" not in clean and "errors:" not in clean


@pytest.mark.asyncio
async def test_a_client_error_still_ends_the_run():
    class Rejected:
        async def call(self, prompt, tools):
            req = httpx.Request("POST", "http://local/v1/chat/completions")
            raise httpx.HTTPStatusError(
                "bad model", request=req, response=httpx.Response(404, request=req)
            )

    with pytest.raises(httpx.HTTPStatusError):
        await run_suite([], _three_tasks(), Rejected(), runs=1)


@pytest.mark.asyncio
async def test_a_malformed_200_runtime_error_is_not_swallowed():
    class Malformed:
        async def call(self, prompt, tools):
            err = RuntimeError("KeyError parsing chat response (model=m, endpoint=http://x)")
            err.__cause__ = KeyError("choices")
            raise err

    with pytest.raises(RuntimeError, match="parsing chat response"):
        await run_suite([], _three_tasks(), Malformed(), runs=1)


@pytest.mark.asyncio
async def test_a_5xx_exhausted_retries_error_is_counted_as_failed_run():
    class Flaky:
        async def call(self, prompt, tools):
            req = httpx.Request("POST", "http://x")
            err = RuntimeError("HTTPStatusError: server error 503 (model=m)")
            err.__cause__ = httpx.HTTPStatusError(
                "server error 503", request=req, response=httpx.Response(503, request=req)
            )
            if prompt == "a":
                raise err
            return ToolCall("t", {})

    rep = await run_suite([], _three_tasks(), Flaky(), runs=1)
    assert rep["errors"] == 1 and rep["tasks"][0]["errors"] == 1


@pytest.mark.asyncio
async def test_a_suite_where_every_call_fails_names_the_first_failure():
    class Down:
        async def call(self, prompt, tools):
            raise _exhausted_retries()

    with pytest.raises(AllCallsFailed) as exc:
        await run_suite([], _three_tasks(), Down(), runs=2)
    msg = str(exc.value)
    assert "every call (6) failed after retries" in msg
    assert "ReadTimeout: no message (model=m" in msg
    assert "num_ctx" not in msg
