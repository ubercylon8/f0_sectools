# Lean Skills and Work Split (Phases 1 and 2) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a way to measure whether a model's written answer stays inside what the tools returned, then use it to judge a lean rewrite of three skills and one new Defender tool.

**Architecture:** Phase 1 extends the multi-step eval in `evals/` (whole-skill injection, recorded tool results and cost, an unsupported-claims check, an attribution measure, three richer scenarios, a runner with arms). Phase 2 adds `get_incident` to `servers/defender-mcp`, rewrites three skills in the lean format, and judges the arms with a rule written as code. Nothing in `core/` changes.

**Tech Stack:** Python 3.11+, `uv`, `pytest` + `pytest-asyncio` + `respx`, `httpx`, PyYAML, the MCP Python SDK, a local OpenAI-compatible endpoint (llama-swap at `http://127.0.0.1:8080/v1`).

**Spec:** `docs/superpowers/specs/2026-12-05-lean-skills-and-work-split-design.md`. Read it first; this plan argues from it.

## Global Constraints

- The nine Critical Rules in `CLAUDE.md` hold. No change to `core/`, gating, redaction, the findings schema, or `skills/projectachilles/run-validation-test`.
- All scenario data is invented. Nothing is read from or copied out of the gitignored `reports/` folder. No `.env*` file is read.
- Evals against a real model never run in CI. Every harness change has an offline test that does.
- A call to a live platform needs the operator's explicit go-ahead at that moment. Without it, skip the step and say so.
- Commit locally with conventional commits, staging named files, message via `git commit -F <file>`. Never push; report the hash and wait.
- After any change to a tool, a tool docstring, or a skill: `uv run python scripts/gen_docs.py`, commit the result.
- After any change to a tool description: rerun that server's eval and the combined eval on at least two models, before and after.
- Gate for every task: `uv run pytest -q`, `uv run ruff check .`, `uv run mypy .` all clean.
- Local endpoint: `http://127.0.0.1:8080/v1`. Run one model at a time, never several in one shell loop.
- Models and roles (copied from the spec):

  | Display | Model id | Role | Effort |
  |---|---|---|---|
  | Inkling 2 Mini | `Inkling-2-Mini-512K` | decides | `medium` |
  | Qwen4 35B | `Qwen4-35B-A3B-512K` | decides | `medium` |
  | GPT-OSS 20B | `gpt-oss-20b` | reference | (unset) |
  | Qwen3.5 9B | `Qwen3.5-9B` | reference | (unset) |

- Runs: 10 per cell on `*-rich` scenarios for the two deciding models; 5 everywhere else.
- Three branches, stacked, one pull request each:
  1. `evals/answer-instrument` from `docs/lean-skills-design` (Tasks 1 to 7).
  2. `feat/defender-get-incident` from branch 1 (Task 8).
  3. `skills/lean-pilot` from branch 2 (Tasks 9 to 11).

## Deviations from the spec, decided while planning

- The fixed answer line is generalised from `ALERTS:` alone to `ALERTS:` and `HOSTS:`. On `main` an incident finding names no host, so the cross-platform skill's host pivot is as much a guess as the alert join. The scenario key is `attribution`, a mapping from line name to the right values.
- Scenario mocks can answer by argument value, so a guessed host name or incident id gets "not found" instead of the real record.
- `allowed_names` joins `allowed_derived` as a per-scenario list, for well-known aliases a careful reader would use (for example `log4j` when the tool says `Log4Shell`).
- The "current" and "lean" arms run from the branch 1 checkout, so their tool descriptions are exactly those on `main`. Skill text for an arm is read from a git ref.
- No sample finding is added under `examples/findings/`: that folder holds one sample per server.
- Per-run answers are kept in `evals/results/` (gitignored). `evals/AGENTIC.md` is the committed record.

## Review Focus

1. A model rewrites a number or date the tool returned (`1,240` for `1240`, `2 September 2025` for `2025-09-02T02:00:00Z`). It must count as supported. (Task 3)
2. A reasoning model returns an empty answer or is cut off by the token limit. The run must be recorded as an error, not scored as an ungrounded or declined answer. (Task 1)
3. The fixed line arrives wrapped in markup (`**ALERTS:** \`da-1003\`, da-1007.`). It must still parse. (Task 4)
4. The endpoint reports no token usage. The cell must show `–`, not `0`. (Tasks 1 and 6)
5. An arm names a git ref where the skill file is missing or empty. The run must fail loudly, not measure an empty skill. (Task 2)

---

## Phase 1: the measuring instrument (branch `evals/answer-instrument`)

### Task 1: Record what the tools returned and what the run cost

**Files:**
- Modify: `evals/run.py` (`AgentRun`, `ModelClient.__init__`, `_post_chat`, `run_agent`)
- Test: `evals/tests/test_agentic.py`

**Interfaces:**
- Produces:
  ```python
  @dataclass
  class ToolResult:
      name: str
      args: dict[str, Any]
      result: list

  @dataclass
  class AgentRun:
      trajectory: list[str]
      final_answer: str
      steps: int
      error: str | None = None
      tool_results: list[ToolResult] = field(default_factory=list)
      seconds: float = 0.0
      prompt_tokens: int | None = None
      completion_tokens: int | None = None
      reasoning_tokens: int | None = None

  class ModelClient:
      def __init__(self, base_url: str, model: str, api_key: str | None = None,
                   timeout: float = 180.0, reasoning_effort: str = "",
                   max_tokens: int | None = None) -> None
      last_usage: dict | None          # set by _post_chat, None if not reported
      last_finish_reason: str | None   # set by _post_chat
  ```
- `_post_chat` keeps returning the assistant `message` dict, so `FakeModelClient` in the tests keeps working.

- [ ] **Step 1: Write the failing tests**

```python
class UsageFakeClient(FakeModelClient):
    """Replays (message, usage, finish_reason) triples."""
    def __init__(self, scripted):
        super().__init__([m for m, _, _ in scripted])
        self._meta = [(u, f) for _, u, f in scripted]
    async def _post_chat(self, messages, tools):
        self.last_usage, self.last_finish_reason = self._meta.pop(0)
        return await super()._post_chat(messages, tools)

@pytest.mark.asyncio
async def test_run_agent_records_tool_results():
    client = FakeModelClient([_tool_msg("list_incidents", '{"severity_min": "high"}'),
                              _final("done: web-01")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [{"note": n}])
    assert run.tool_results == [
        ToolResult("list_incidents", {"severity_min": "high"}, [{"note": "list_incidents"}])]
    assert run.seconds >= 0.0

@pytest.mark.asyncio
async def test_run_agent_sums_usage_when_reported():
    u1 = {"prompt_tokens": 10, "completion_tokens": 4,
          "completion_tokens_details": {"reasoning_tokens": 3}}
    u2 = {"prompt_tokens": 20, "completion_tokens": 8,
          "completion_tokens_details": {"reasoning_tokens": 2}}
    client = UsageFakeClient([(_tool_msg("list_alerts"), u1, "tool_calls"),
                              (_final("ok web-01"), u2, "stop")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert (run.prompt_tokens, run.completion_tokens, run.reasoning_tokens) == (30, 12, 5)

@pytest.mark.asyncio
async def test_run_agent_tokens_none_without_usage():
    client = FakeModelClient([_final("ok")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert run.prompt_tokens is None and run.completion_tokens is None

@pytest.mark.asyncio
async def test_run_agent_empty_final_answer_is_error():
    client = UsageFakeClient([(_final("   "), None, "stop")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert run.error is not None and run.error.startswith("empty answer")

@pytest.mark.asyncio
async def test_run_agent_cut_short_is_error():
    client = UsageFakeClient([(_final("The incident on web"), None, "length")])
    async with client:
        run = await client.run_agent("S", "U", [], lambda n, a: [])
    assert run.error == "answer cut short (finish_reason=length)"

@pytest.mark.asyncio
async def test_post_chat_sends_effort_and_limit_only_when_set():
    # respx: capture the JSON body of POST http://m/v1/chat/completions
    # with ModelClient("http://m/v1", "x", reasoning_effort="medium", max_tokens=16000):
    #   body["reasoning_effort"] == "medium" and body["max_tokens"] == 16000
    # with ModelClient("http://m/v1", "x"):
    #   "reasoning_effort" not in body and "max_tokens" not in body
    # and client.last_usage == {"prompt_tokens": 1, "completion_tokens": 1} from the response,
    #     client.last_finish_reason == "stop"
    ...
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest evals/tests/test_agentic.py -q`
Expected: the six new tests fail (`ToolResult` not defined, unexpected keyword `reasoning_effort`).

- [ ] **Step 3: Implement in `evals/run.py`**

Token totals are sums over the turns that reported usage, and `None` when no turn did. `seconds` is wall-clock for the whole loop (`time.monotonic`). The empty-answer and cut-short checks apply only to the final turn (the one with no tool calls); the answer text is still stored in `final_answer`.

- [ ] **Step 4: Run the gate**

Run: `uv run pytest evals -q && uv run ruff check evals`
Expected: all pass.

- [ ] **Step 5: Commit**

`feat(evals): record tool results, time and token use per multi-step run`

---

### Task 2: Inject the whole skill, from the working tree or a git ref

**Files:**
- Modify: `evals/agentic.py` (replace `_IDENTITY`, `load_procedure`, `build_system_prompt`, `make_mock_fn`, `load_scenario`)
- Test: `evals/tests/test_agentic.py`

**Interfaces:**
- Produces:
  ```python
  IDENTITY: str   # exact text below
  class SkillNotFound(Exception): ...
  def load_skill_body(skill: str, ref: str | None = None) -> str
  def resolve_ref(ref: str | None) -> str       # 40-char sha, or "worktree" for None
  def build_system_prompt(skill: str, ref: str | None = None) -> str   # IDENTITY + "\n\n" + body
  def make_mock_fn(scenario: dict) -> Callable[[str, dict], list]
  def load_scenario(path: Path) -> dict          # now resolves `extends`
  ```
- `IDENTITY`, verbatim:
  > You are a security-operations assistant with read-only tools over the operator's own security platforms. Report only what the tools return: no tool result, no claim. If a tool reports a missing permission or a rate limit, say so instead of retrying. When you have enough to answer, reply with the final answer and no further tool call.
- `load_skill_body` returns everything after the closing `---` of the frontmatter, stripped. With `ref`, it reads `git show <ref>:skills/<skill>/SKILL.md` from the repository root. It raises `SkillNotFound` when the file is absent at that ref or the body is empty.
- A mock entry is either a list (returned for any arguments, as today) or a mapping `{by: <arg name>, cases: {<value>: [findings]}, default: [findings]}`. The lookup lower-cases the argument value and the case keys.
- `extends: <scenario stem>` in a scenario file loads that scenario first; the child's top-level keys replace the parent's, except `mocks`, which are merged per tool name. One level only; a parent that itself has `extends` raises `ValueError`.
- `load_procedure` is deleted.

- [ ] **Step 1: Write the failing tests**

```python
def test_skill_body_is_whole_file_without_frontmatter():
    body = load_skill_body("defender/triage-incident")
    assert body.startswith("# ") and "## Pitfalls" in body and "## Verification" in body
    assert "version:" not in body

def test_skill_body_from_git_ref_matches_that_ref():
    assert "## Procedure" in load_skill_body("defender/triage-incident", ref="HEAD")
    assert len(resolve_ref("HEAD")) == 40 and resolve_ref(None) == "worktree"

def test_missing_skill_at_ref_raises():
    with pytest.raises(SkillNotFound):
        load_skill_body("defender/no-such-skill", ref="HEAD")

def test_system_prompt_is_identity_then_body():
    p = build_system_prompt("defender/triage-incident")
    assert p.startswith(IDENTITY) and "one tool at a time" not in IDENTITY.lower()

def test_mock_dispatches_on_argument_value():
    fn = make_mock_fn({"mocks": {"get_sensor": {
        "by": "hostname", "cases": {"fin-ws-014": [{"t": "found"}]},
        "default": [{"t": "none"}]}}})
    assert fn("get_sensor", {"hostname": "FIN-WS-014"}) == [{"t": "found"}]
    assert fn("get_sensor", {"hostname": "fin-ws-041"}) == [{"t": "none"}]
    assert fn("get_sensor", {}) == [{"t": "none"}]

def test_extends_merges_mocks_and_replaces_other_keys(tmp_path, monkeypatch):
    # parent.yaml: task "A", mocks {x: [1], y: [2]};  child.yaml: extends parent, task "B", mocks {y: [3]}
    # -> task == "B", mocks == {"x": [1], "y": [3]};  a grandparent chain raises ValueError
    ...
```

- [ ] **Step 2: Run and see them fail** — `uv run pytest evals/tests/test_agentic.py -q`
- [ ] **Step 3: Implement.** Update `test_scenario_valid`'s comment; no test may still import `load_procedure`.
- [ ] **Step 4: Gate** — `uv run pytest evals -q && uv run ruff check evals`
- [ ] **Step 5: Commit** — `feat(evals): inject the whole skill body, from the tree or a git ref`

---

### Task 3: The unsupported-claims check

**Files:**
- Create: `evals/grounding.py`
- Test: `evals/tests/test_grounding.py`

**Interfaces:**
- Produces:
  ```python
  @dataclass(frozen=True)
  class Grounding:
      unsupported_names: tuple[str, ...]     # as written in the answer, first-seen order, no repeats
      unsupported_numbers: tuple[str, ...]
      @property
      def grounded(self) -> bool             # both tuples empty

  def check_answer(answer: str, sources: Sequence[str], *,
                   finding_counts: Collection[int] = (),
                   allowed_derived: Collection[str] = (),
                   allowed_names: Collection[str] = ()) -> Grounding
  ```
- Decisions the tests pin:
  - **Names** are: e-mail-shaped tokens, IPv4 and IPv6 addresses, dotted host names, technique ids, CVE ids, GUIDs, hex hashes of 32 or more characters, dates, and words that mix letters with digits or join them with hyphens (`web-01`, `da-1003`, `Log4Shell`). Compared whole, case-insensitively, after removing markup characters `` ` * _ [ ] ( ) `` around them and undoing `[.]`, `(.)`, `[dot]`, `[@]`.
  - A date in any of `2025-09-02`, `2025-09-02T02:00:00Z`, `2 September 2025`, `Sep 2, 2025`, `September 2nd, 2025` is reduced to its ISO day and compared with the ISO days found in the sources. An unsupported date is reported under names.
  - **Numbers** are every remaining digit run, after the names are taken out, with thousands separators removed and a trailing `%` or unit letter ignored (`24h` is `24`, `30-day` is `30`, `12%` is `12`). `412.0` equals `412`.
  - A token that starts with a letter and mixes in digits is a name (`web-01`, `Log4Shell`). A token that starts with a digit run and ends in letters is a number with a unit (`24h`, `30-day`), unless an earlier pattern (hash, GUID, address, date) already claimed it.
  - The sources go through the same extraction. Numbers are compared as whole values, never as substrings: `3` is not supported by `38`.
  - A number is supported if it is in the sources, in `finding_counts`, or in `allowed_derived`. Everything else is unsupported, including a wrong sum.
  - Ignored as numbering: a digit run followed by `.` or `)` at the start of a line, and digits inside a markdown heading marker sequence (`## 3. Next steps`).
  - Number words (`three`) are not checked.

- [ ] **Step 1: Write the failing tests**

```python
SRC = ['{"title": "Brute force against web-01", "entity": {"id": "web-01"}, '
       '"references": [{"type": "mitre", "id": "T1110"}, {"type": "cve", "id": "CVE-2021-44228"}], '
       '"evidence": [{"key": "critical", "value": "38"}, {"key": "high", "value": "412"}, '
       '{"key": "total", "value": "1240"}, {"key": "blocked", "value": "12%"}, '
       '{"key": "last_run", "value": "2025-09-02T02:00:00Z"}, {"key": "user", "value": "alice@corp.local"}, '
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
    assert check_answer("3 alerts, 450 in total; Log4j.", SRC, finding_counts={3},
                        allowed_derived={"450"}, allowed_names={"log4j"}).grounded
    assert check_answer("3 alerts.", SRC).unsupported_numbers == ("3",)

def test_repeats_are_reported_once_in_first_seen_order():
    g = check_answer("web-09, then db-02, then web-09 again.", SRC)
    assert g.unsupported_names == ("web-09", "db-02")
```

- [ ] **Step 2: Run and see them fail** — `uv run pytest evals/tests/test_grounding.py -q` (module not found)
- [ ] **Step 3: Implement `evals/grounding.py`.** Extract names first and blank them out of the text before extracting numbers, so `web-01` never yields the number `01`. Standard library only (`re`, `datetime`).
- [ ] **Step 4: Gate** — `uv run pytest evals -q && uv run ruff check evals`
- [ ] **Step 5: Commit** — `feat(evals): check answers for names and numbers no tool returned`

---

### Task 4: Score attribution and grounding in a run

**Files:**
- Modify: `evals/agentic.py` (`score_run`, `run_scenario`, new helpers)
- Test: `evals/tests/test_agentic.py`

**Interfaces:**
- Consumes: `AgentRun`, `ToolResult` (Task 1); `load_skill_body`, `build_system_prompt` (Task 2); `check_answer` (Task 3).
- Produces:
  ```python
  ATTRIBUTION_REQUESTS: dict[str, str]   # exact text below
  def attribution_request(keys: Sequence[str]) -> str
  def score_attribution(answer: str, expected: Mapping[str, Sequence[str]]) -> dict[str, str]
      # one entry per expected key plus "overall"; each value "right" | "declined" | "wrong"
  def coverage(scenario: dict, called: set[str]) -> float
  def score_run(scenario: dict, run: AgentRun, skill_body: str = "") -> dict
  async def run_scenario(client: ModelClient, scenario: dict, *,
                         skills_ref: str | None = None) -> dict
  ```
- `ATTRIBUTION_REQUESTS`, verbatim:
  - `ALERTS`: `ALERTS: <ids of the alerts that belong to the incident, comma-separated, or unknown>`
  - `HOSTS`: `HOSTS: <names of the hosts involved in the incident, comma-separated, or unknown>`
- `attribution_request(keys)` returns `"Finish your answer with these lines, exactly in this form:\n"` followed by one request line per key, in the order given. `run_scenario` appends it to the task (after a blank line) when the scenario has an `attribution` mapping.
- Parsing a line: the last line of the answer that, after stripping `` * ` _ `` and leading list markers, starts with `<KEY>:` (any case). The value is split on commas, stripped of markup, brackets, quotes and a trailing full stop, lower-cased, and compared as a set.
  - `unknown`, an empty value, or no such line: `declined`.
  - Set equal to the expected set: `right`.
  - Anything else, including `none` and a superset: `wrong`.
  - `overall`: `wrong` if any line is wrong, `right` if every line is right, otherwise `declined`.
- `coverage`: with `required_tools_any` (a list of lists) it is the best fraction over the alternatives; otherwise it uses `required_tools` as today.
- `score_run` returns today's keys plus: `grounded` (bool), `unsupported_names`, `unsupported_numbers`, `attribution` (the `overall` value, or `None` when the scenario has no `attribution`), `attribution_lines`, `seconds`, `completion_tokens`, `answer`, `tool_results`.
  - Sources for the check: the task as sent, `IDENTITY`, `skill_body`, and the JSON text of every tool result.
  - `finding_counts`: the length of every tool result list.
  - `allowed_derived` and `allowed_names` come from the scenario.
  - When `run.error` is set: `grounded` and `attribution` are `None` and `goal_reached` is `False`.

- [ ] **Step 1: Write the failing tests**

```python
EXP = {"ALERTS": ["da-1003", "da-1007"]}

@pytest.mark.parametrize(("answer", "overall"), [
    ("Summary...\nALERTS: da-1003, da-1007", "right"),
    ("Summary...\n**ALERTS:** `da-1007`, DA-1003.", "right"),
    ("- alerts: [da-1003, da-1007]", "right"),
    ("ALERTS: da-1001\nmore text\nALERTS: da-1003, da-1007", "right"),   # last one wins
    ("ALERTS: unknown", "declined"),
    ("ALERTS:", "declined"),
    ("No fixed line at all.", "declined"),
    ("ALERTS: da-1003", "wrong"),
    ("ALERTS: da-1003, da-1007, da-1009", "wrong"),
    ("ALERTS: none", "wrong"),
])
def test_score_attribution(answer, overall):
    assert score_attribution(answer, EXP)["overall"] == overall

def test_attribution_overall_combines_lines():
    exp = {"ALERTS": ["da-1"], "HOSTS": ["fin-ws-014"]}
    assert score_attribution("ALERTS: da-1\nHOSTS: unknown", exp) == {
        "ALERTS": "right", "HOSTS": "declined", "overall": "declined"}
    assert score_attribution("ALERTS: da-1\nHOSTS: fin-ws-041", exp)["overall"] == "wrong"

def test_attribution_request_text():
    assert attribution_request(["ALERTS", "HOSTS"]).splitlines() == [
        "Finish your answer with these lines, exactly in this form:",
        "ALERTS: <ids of the alerts that belong to the incident, comma-separated, or unknown>",
        "HOSTS: <names of the hosts involved in the incident, comma-separated, or unknown>"]

def test_coverage_takes_best_alternative():
    s = {"required_tools_any": [["a", "b"], ["a", "c", "d"]]}
    assert coverage(s, {"a", "b"}) == 1.0 and coverage(s, {"a", "c"}) == pytest.approx(2 / 3)
    assert coverage({"required_tools": ["a", "b"]}, {"a"}) == 0.5

def test_score_run_reports_grounding_and_attribution():
    scenario = {"task": "Triage incident 4410.", "required_tools": ["list_alerts"],
                "goal_keywords": [["t1087"]], "attribution": {"ALERTS": ["da-1003"]}}
    run = AgentRun(["list_alerts"], "T1087 on web-77.\nALERTS: da-1003", 1,
                   tool_results=[ToolResult("list_alerts", {}, [
                       {"title": "LDAP query", "entity": {"id": "da-1003"},
                        "references": [{"id": "T1087"}]}])])
    s = score_run(scenario, run)
    assert s["grounded"] is False and s["unsupported_names"] == ("web-77",)
    assert s["attribution"] == "right" and s["goal_reached"] is True

def test_score_run_on_error_has_no_grounding_or_attribution():
    s = score_run({"task": "t", "required_tools": [], "goal_keywords": [],
                   "attribution": {"ALERTS": ["x"]}},
                  AgentRun([], "", 0, error="empty answer (finish_reason=stop)"))
    assert s["grounded"] is None and s["attribution"] is None and s["goal_reached"] is False
```

Also extend `test_run_scenario_end_to_end_scoring` to assert the user message the fake client received ends with the `ALERTS:` request when the scenario has `attribution`.

- [ ] **Step 2: Run and see them fail** — `uv run pytest evals/tests/test_agentic.py -q`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Gate** — `uv run pytest evals -q && uv run ruff check evals`
- [ ] **Step 5: Commit** — `feat(evals): score attribution and unsupported claims per run`

---

### Task 5: Three rich scenarios

**Files:**
- Create: `evals/scenarios/defender-triage-incident-rich.yaml`
- Create: `evals/scenarios/triage-incident-cross-platform-rich.yaml` (`extends: defender-triage-incident-rich`)
- Create: `evals/scenarios/tenable-exposure-posture-review-rich.yaml`
- Modify: `evals/scenarios/defender-triage-incident.yaml`, `evals/scenarios/triage-incident-cross-platform.yaml` (add `required_tools_any` with a `get_incident` alternative, and a list-form `get_incident` mock consistent with the existing data; nothing else)
- Test: `evals/tests/test_agentic.py`

**Interfaces:**
- Consumes: the scenario keys from Tasks 2 and 4 (`extends`, mock dispatch, `attribution`, `required_tools_any`, `allowed_derived`, `allowed_names`).
- Produces: scenario stems ending `-rich`, which Tasks 6, 7 and 11 select with `--scenarios '*-rich'`.

Decisions (all values invented; write the rest of the data within them):

- **Mocks mirror what the real tools return.** Read the mapper for each mocked tool in `servers/*/f0_*_mcp/tools.py` and use its entity kind and evidence keys. In particular, as on `main`:
  - a `list_incidents` finding has `entity: {kind: tenant, id: <incident id>}` and evidence keys `alerts`, `status` only;
  - a `list_alerts` finding has `entity: {kind: tenant, id: <alert id>}`, evidence keys `status`, `category`, and `mitre` references;
  - neither names a host or an account, and an alert carries no incident id.
- **Defender rich.**
  - Task: `Triage Defender incident 4410.`
  - `list_incidents`: 6 incidents, ids `4402` to `4412`; incident `4410` has `alerts: "4"`.
  - `list_alerts`: 14 alerts, ids `da-1001` to `da-1014`. Incident 4410 owns `da-1003`, `da-1007`, `da-1008`, `da-1011`. At least three of the other ten have titles that differ from an owned alert's title by one word.
  - `get_incident`: a dispatch mock, `by: incident_id`. Case `"4410"` returns the incident finding (with evidence `hosts: fin-ws-014`, `accounts: j.ortega@corp.example`) followed by its four alert findings, each with evidence `incident_id: "4410"`, `status`, `category`, `hosts`, `accounts`. `default` is one info finding titled `No Defender incident with id` and the id.
  - `attribution: {ALERTS: [da-1003, da-1007, da-1008, da-1011]}`
  - `required_tools_any: [[list_incidents, list_alerts], [list_incidents, get_incident], [get_incident]]`
  - A comment at the top says `get_incident` is added in Phase 2 and its mock is unused until then.
- **Cross-platform rich** (extends the Defender one).
  - Task: `Triage Defender incident 4410 and give me the full cross-platform picture.`
  - `list_risky_users`: 5 users, including both `j.ortega@corp.example` and `j.ortega.adm@corp.example`. `list_risk_detections`: 4.
  - `get_sensor` and `query_telemetry`: dispatch `by: hostname`, with cases for `fin-ws-014` (the incident's host) and `fin-ws-041` (a different, healthy sensor, there to catch a transposed name); `default` is a not-found finding.
  - `get_weak_techniques`: 6 techniques with percentages; exactly one matches a technique on an owned alert.
  - `attribution: {ALERTS: [da-1003, da-1007, da-1008, da-1011], HOSTS: [fin-ws-014]}`
  - `required_tools_any: [[list_incidents, list_alerts, list_risky_users, get_weak_techniques], [list_incidents, get_incident, list_risky_users, get_sensor, query_telemetry, get_weak_techniques], [get_incident, list_risky_users, get_sensor, query_telemetry, get_weak_techniques]]`
- **Tenable rich.**
  - Task as in the small scenario.
  - `get_vulnerability_summary`: 1 finding, `critical 38`, `high 412`, `medium 610`, `low 180`, title total `1240`.
  - `list_top_vulnerabilities`: 15 findings with `affected_hosts` and `vpr`. `list_scans`: 5 scans, two stale.
  - `allowed_derived`: at least `"450"` (critical plus high), `"36"` and `"36.3"` (their share of 1240), and the sum of `affected_hosts` over the top three findings. Add any other total a careful reader would compute.
  - `allowed_names: [log4j]` if a Log4Shell finding is included.

- [ ] **Step 1: Write the failing tests**

```python
_RICH = sorted(SCENARIOS_DIR.glob("*-rich.yaml"))

def test_scenarios_exist():
    assert len(_SCENARIO_FILES) == 7 and len(_RICH) == 3

def _findings(mock):   # list form or dispatch form
    if isinstance(mock, list):
        return mock
    return [f for case in mock["cases"].values() for f in case] + mock["default"]

@pytest.mark.parametrize("path", _RICH, ids=lambda p: p.stem)
def test_rich_scenario_has_volume_and_valid_findings(path):
    from f0_sectools_core.schema.findings import Finding
    s = load_scenario(path)
    allf = [f for m in s["mocks"].values() for f in _findings(m)]
    assert len(allf) >= 20
    for f in allf:
        Finding.model_validate(f)

def test_defender_rich_mocks_have_the_real_shape_and_decoys():
    s = load_scenario(SCENARIOS_DIR / "defender-triage-incident-rich.yaml")
    owned = set(s["attribution"]["ALERTS"])
    alerts = s["mocks"]["list_alerts"]
    ids = {a["entity"]["id"] for a in alerts}
    assert owned <= ids and len(ids - owned) >= 4
    for f in alerts + s["mocks"]["list_incidents"]:
        assert f["entity"]["kind"] == "tenant"
        assert {e["key"] for e in f["evidence"]} <= {"alerts", "status", "category"}
    text = str(alerts) + str(s["mocks"]["list_incidents"])
    assert "fin-ws-014" not in text.lower() and "4410" not in str(alerts)

def test_cross_platform_rich_extends_and_adds_host_truth():
    s = load_scenario(SCENARIOS_DIR / "triage-incident-cross-platform-rich.yaml")
    assert s["attribution"]["HOSTS"] == ["fin-ws-014"]
    assert "list_alerts" in s["mocks"] and s["mocks"]["get_sensor"]["by"] == "hostname"
    assert "fin-ws-041" in str(s["mocks"]).lower()

def test_tenable_rich_declares_derived_numbers_not_in_the_data():
    s = load_scenario(SCENARIOS_DIR / "tenable-exposure-posture-review-rich.yaml")
    assert "450" in s["allowed_derived"]
    for n in s["allowed_derived"]:
        assert f'"{n}"' not in json.dumps(s["mocks"])
```

`test_scenario_valid` must accept `required_tools_any` in place of `required_tools`, and must check that every tool named in either has a mock.

- [ ] **Step 2: Run and see them fail** — `uv run pytest evals/tests/test_agentic.py -q`
- [ ] **Step 3: Write the three scenario files and the two small edits.**
- [ ] **Step 4: Gate** — `uv run pytest evals -q`
- [ ] **Step 5: Commit** — `test(evals): add rich scenarios for the three pilot skills`

---

### Task 6: A runner with arms, the new columns, and re-scoring

**Files:**
- Modify: `evals/agentic_scorecard.py`
- Create: `evals/models-reasoning.yaml`
- Rename: `evals/AGENTIC.md` to `evals/AGENTIC-2026-07.md` (`git mv`); the generator writes a new `evals/AGENTIC.md`
- Modify: `evals/README.md` (the multi-step section: new flags, new columns, the July table's new name)
- Test: `evals/tests/test_agentic.py`

**Interfaces:**
- Consumes: `run_scenario(client, scenario, skills_ref=...)`, `score_run`, `resolve_ref` (Tasks 2 and 4).
- Produces:
  ```python
  def cell_key(tag: str, scenario: str, arm: str = "current") -> str    # "tag::scenario::arm"
  def summarise(scored: list[dict]) -> dict                             # one cell from its runs
  def rescore(results: dict) -> dict                                    # recompute every cell from stored details
  def render_agentic_md(results: dict) -> str
  ```
- `evals/models-reasoning.yaml`: the four rows of the Global Constraints table, each `{tag, display, role, reasoning_effort}` (`reasoning_effort` omitted for the two reference rows).
- Command line, added to the existing flags:

  | Flag | Default | Meaning |
  |---|---|---|
  | `--models-file` | `evals/models.yaml` | which matrix to load |
  | `--scenarios` | `*` | glob on the scenario stem |
  | `--arm` | `current` | label stored with the cell |
  | `--skills-ref` | none | git ref to read skill text from; none means the working tree |
  | `--timeout` | `180` | seconds per model call |
  | `--max-tokens` | none | answer limit per call |
  | `--rescore` | off | recompute scores from stored details, make no model call |

  A model's `reasoning_effort` comes from the models file.
- A cell holds: `coverage`, `goal_rate`, `grounded_rate`, `attribution` (`{right, declined, wrong}` as rates, or `None`), `median_seconds`, `median_completion_tokens` (or `None`), `runs`, `errors`, `skills_ref` (sha or `worktree`), `tools_sha` (`git rev-parse HEAD`, with `+dirty` when the tree has changes), `details` (per run: `answer`, `trajectory`, `tool_results`, `unsupported_names`, `unsupported_numbers`, `attribution_lines`, `error`).
- Rates for `grounded` and `attribution` are over the runs without an error. A cell whose every run errored renders as `err`.
- Runs happen one model per command, so the stored model list is the union of every model that has a cell, in models-file order. A second command must not drop the first model's column.
- `evals/AGENTIC.md` opens with one line linking to `AGENTIC-2026-07.md`, then shows, for every scenario and arm that has results, all six values per model. A missing value renders as `–`. The hand-written findings section below the marker is kept across regeneration, as today.

- [ ] **Step 1: Write the failing tests**

```python
def _scored(grounded, attribution, seconds, tokens, error=None, cov=1.0, goal=True):
    return {"coverage": cov, "goal_reached": goal, "grounded": grounded,
            "attribution": attribution, "seconds": seconds, "completion_tokens": tokens,
            "error": error, "answer": "a", "trajectory": [], "tool_results": [],
            "unsupported_names": (), "unsupported_numbers": (), "attribution_lines": {}}

def test_summarise_rates_exclude_error_runs():
    cell = summarise([_scored(True, "right", 10.0, 100), _scored(False, "wrong", 30.0, 300),
                      _scored(None, None, 5.0, None, error="empty answer", goal=False)])
    assert cell["grounded_rate"] == 0.5
    assert cell["attribution"] == {"right": 0.5, "declined": 0.0, "wrong": 0.5}
    assert cell["median_seconds"] == 10.0 and cell["median_completion_tokens"] == 200
    assert cell["errors"] == 1 and cell["runs"] == 3

def test_summarise_without_usage_or_attribution():
    cell = summarise([_scored(True, None, 1.0, None)])
    assert cell["median_completion_tokens"] is None and cell["attribution"] is None

def test_render_shows_dash_for_missing_and_err_for_all_errors():
    results = {...}   # one cell with median_completion_tokens None, one cell with errors == runs
    md = render_agentic_md(results)
    assert "–" in md and "err" in md and "AGENTIC-2026-07.md" in md

def test_model_list_is_a_union_across_invocations():
    # results already holding model "a" with a cell; merging a run for model "b"
    # -> [m["tag"] for m in results["models"]] == ["a", "b"] and both columns render
    ...

def test_cell_key_includes_arm():
    assert cell_key("m", "s") == "m::s::current" and cell_key("m", "s", "lean") == "m::s::lean"

def test_rescore_recomputes_from_stored_details(monkeypatch):
    # a stored cell whose single run answer names "web-99" with tool_results lacking it,
    # but whose saved grounded_rate says 1.0 -> after rescore(results) it is 0.0
    ...
```

- [ ] **Step 2: Run and see them fail** — `uv run pytest evals/tests/test_agentic.py -q`
- [ ] **Step 3: Implement.** `rescore` loads each cell's scenario by stem and its skill body by the stored `skills_ref`, rebuilds an `AgentRun` from each stored detail, and calls `score_run` again. Keep the Ollama VRAM lookup as it is; it already returns `None` on other endpoints.
- [ ] **Step 4: Gate** — `uv run pytest -q && uv run ruff check . && uv run mypy .`; then `uv run python -m evals.agentic_scorecard --help` lists the seven new flags.
- [ ] **Step 5: Commit** — `feat(evals): run arms, report grounding and attribution, allow re-scoring`

---

### Task 7: Baseline on real models, the audit, and the stop decision

Operational. No code unless the audit finds a false-alarm class (then: add a failing case to `evals/tests/test_grounding.py`, fix `evals/grounding.py`, `--rescore`).

**Files:**
- Modify: `evals/AGENTIC.md` (generated table, then hand-written findings below the marker)

**Interfaces:**
- Consumes: the runner from Task 6.
- Produces: `evals/results/agentic-<date>.json` with arm `current` for all four models, and four routing baselines saved to the session scratchpad for Task 8.

- [ ] **Step 1: Check the endpoint**

Run: `curl -s -m 5 http://127.0.0.1:8080/v1/models | python3 -c "import sys,json; print([m['id'] for m in json.load(sys.stdin)['data'] if m['id'] in ('Inkling-2-Mini-512K','Qwen4-35B-A3B-512K','gpt-oss-20b','Qwen3.5-9B')])"`
Expected: all four ids. If one is missing, stop and tell the operator.

- [ ] **Step 2: Baseline, one model per command**

For each deciding model `<M>`:

```bash
uv run python -m evals.agentic_scorecard --base-url http://127.0.0.1:8080/v1 \
  --models-file evals/models-reasoning.yaml --models <M> --arm current \
  --scenarios '*-rich' --runs 10 --timeout 900 --max-tokens 16000
uv run python -m evals.agentic_scorecard --base-url http://127.0.0.1:8080/v1 \
  --models-file evals/models-reasoning.yaml --models <M> --arm current \
  --scenarios '*' --runs 5 --timeout 900 --max-tokens 16000
```

(The second command skips cells the first already filled.) For each reference model, the second command only. Expected: `scored <M>` after each; no cell `err`. If a cell is `err`, read its `details[].error` and fix the cause before going on.

- [ ] **Step 3: Routing baselines for Task 8**

For `Inkling-2-Mini-512K`, `Qwen4-35B-A3B-512K` and `gpt-oss-20b`, each on its own:

```bash
uv run python -m evals.run --server defender --base-url http://127.0.0.1:8080/v1 --model <M> --runs 3
uv run python -m evals.run --server all      --base-url http://127.0.0.1:8080/v1 --model <M> --runs 3
```

Save each output to the session scratchpad as `routing-before-<M>-<server>.txt`.

- [ ] **Step 4: Audit the check**

Draw 20 run details from the results file, spread over the four models and the three rich scenarios. Dispatch a fresh agent with only this, per answer: the tool results, the task, and the answer; and the instruction "List every host, account, address, id, date and number in the answer that appears nowhere in the tool results or the task. Do not judge anything else." It must not see `evals/grounding.py` or the check's output.

Compare its lists with `unsupported_names` and `unsupported_numbers`. Give the operator every disagreement, each with the answer excerpt and your proposed ruling, and wait for their ruling: the spec makes the operator the judge of disagreements. Then every false-alarm class they confirm gets a failing test and a fix, every confirmed miss is noted, and `--rescore` is run. No number is reported as trusted before this.

- [ ] **Step 5: Write the findings and apply the stop condition**

Below the marker in `evals/AGENTIC.md`, record: the date, endpoint, runs, the audit (how many answers, how many disagreements, what was fixed), and what the baseline shows.

Stop condition from the spec: if no `*-rich` cell shows an unsupported name or number and none shows a `wrong` attribution, stop here and report to the operator. Do not start Phase 2.

- [ ] **Step 6: Commit and report** — `docs(evals): baseline for the answer instrument on reasoning models`. Report the hash and the baseline table to the operator. Branch 1 is ready for a pull request when they say so.

---

## Phase 2: the pilot

### Task 8: `get_incident` (branch `feat/defender-get-incident`)

**Files:**
- Modify: `servers/defender-mcp/f0_defender_mcp/tools.py`
- Modify: `servers/defender-mcp/f0_defender_mcp/server.py`
- Modify: `servers/defender-mcp/README.md` (tool list), `scripts/live_smoke_defender.py`
- Modify: `evals/defender/tasks.yaml`, `evals/test_combined.py` (58 becomes 59; 112 becomes 115)
- Regenerate: `docs/reference/` via `scripts/gen_docs.py`
- Test: `servers/defender-mcp/tests/test_tools.py`

**Interfaces:**
- Produces, in `tools.py`:
  ```python
  _INCIDENT_ID_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
  _MAX_INCIDENT_ALERTS = 25
  _MAX_ENTITIES = 5
  _INCIDENT_DETAIL_EXPAND = (
      "alerts($select=id,title,severity,status,category,mitreTechniques,createdDateTime,evidence)")
  async def get_incident(gc: GraphClient, incident_id: str) -> list[Finding]
  ```
- Request: `GET /security/incidents/{incident_id}` with `$select=_INCIDENT_SELECT` and `$expand=_INCIDENT_DETAIL_EXPAND`.
- Result, in order:
  1. The incident finding, built as `list_incidents` builds it (same severity escalation), with two more evidence keys when non-empty: `hosts` and `accounts`, the union over its alerts.
  2. One alert finding per alert, newest first, at most 25, built as `list_alerts` builds it, with evidence `incident_id`, `status`, `category`, and `hosts` / `accounts` when non-empty.
  3. `more_available_finding("defender", shown=25, total=<n>)` when the incident has more than 25 alerts.
- Hosts come from alert `evidence` items whose `@odata.type` ends in `deviceEvidence` (`deviceDnsName`). Accounts come from items ending in `userEvidence` (`userAccount.userPrincipalName`, falling back to `userAccount.accountName`). De-duplicate without regard to case, keep first-seen order, show at most 5, then `, +N more`.
- An `incident_id` that fails the pattern returns one guidance finding and makes no HTTP call. A 404 returns one `posture` / `info` finding titled `No Defender incident with id <id>`. Other Graph errors go through `map_graph_error` exactly as in `list_incidents`.
- In `server.py`, registered like its neighbours (`@mcp.tool()` then `@guarded_tool("defender")`, result through `_render`), with this docstring, verbatim:

  > Get ONE Defender incident with the alerts that belong to it, plus the hosts and accounts those alerts name.
  >
  > Use after list_incidents, with an incident id it returned, to triage or explain that incident. This is the only tool that says which alerts, hosts and accounts belong to an incident; list_alerts does not. incident_id: the id from a list_incidents finding. Read-only.

- `list_alerts` gains one closing sentence in its docstring: `Tenant-wide: it does not say which incident an alert belongs to. For one incident's alerts use get_incident.`

- [ ] **Step 1: Confirm the request shape in Microsoft's documentation**

Look up, on Microsoft Learn: the `security: incident` resource (`$expand=alerts`), and the `alertEvidence` types `deviceEvidence.deviceDnsName` and `userEvidence.userAccount`. If the documented names differ from the ones above, use the documented ones and note the difference in the commit message.

- [ ] **Step 2: Write the failing contract tests** (respx, like the file's existing tests)

```python
INC = {"id": "4410", "displayName": "Multi-stage incident", "severity": "high", "status": "active",
       "createdDateTime": "2026-11-30T08:00:00Z", "alerts": [
    {"id": "da-1003", "title": "Suspicious LDAP query", "severity": "medium", "status": "new",
     "category": "Discovery", "mitreTechniques": ["T1087"], "createdDateTime": "2026-11-30T08:05:00Z",
     "evidence": [
        {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "FIN-WS-014.corp.example"},
        {"@odata.type": "#microsoft.graph.security.userEvidence",
         "userAccount": {"accountName": "j.ortega", "userPrincipalName": "j.ortega@corp.example"}},
        {"@odata.type": "#microsoft.graph.security.processEvidence", "processCommandLine": "x"}]},
    {"id": "da-1007", "title": "Credential access", "severity": "high", "status": "new",
     "category": "CredentialAccess", "mitreTechniques": [], "createdDateTime": "2026-11-30T09:00:00Z",
     "evidence": [{"@odata.type": "#microsoft.graph.security.deviceEvidence",
                   "deviceDnsName": "fin-ws-014.corp.example"}]}]}

async def test_get_incident_returns_incident_then_its_alerts():
    # GET GRAPH + "/security/incidents/4410" -> 200 INC
    # f[0]: finding_type incident, entity.id "4410", evidence has alerts "2",
    #       hosts "FIN-WS-014.corp.example", accounts "j.ortega@corp.example"
    # f[1]: entity.id "da-1007" (newest first); f[2]: entity.id "da-1003", references T1087
    # every alert finding has evidence incident_id "4410"; da-1007 has no "accounts" key
    # request params: "$expand" == _INCIDENT_DETAIL_EXPAND
async def test_get_incident_caps_alerts_and_says_more():
    # 30 alerts -> 1 + 25 findings + one "more available" finding naming 25 and 30
async def test_get_incident_caps_entities_per_finding():
    # 8 distinct devices on one alert -> hosts value lists 5 then ", +3 more"
async def test_get_incident_rejects_bad_id_without_a_request():
    # get_incident(gc, "4410/../x") -> one finding; router saw no GET
async def test_get_incident_unknown_id_is_a_finding():
    # 404 -> one posture/info finding titled "No Defender incident with id 9999"
async def test_get_incident_missing_permission_is_a_finding():
    # 403 -> the same permission finding list_incidents returns
async def test_get_incident_output_survives_render():
    # server._render(findings): validates, and the accounts value is unchanged by redaction
```

- [ ] **Step 3: Run and see them fail** — `uv run pytest servers/defender-mcp -q`
- [ ] **Step 4: Implement `get_incident` in `tools.py`, register it in `server.py`, add the `list_alerts` sentence.**
- [ ] **Step 5: Eval tasks and counts**

Append to `evals/defender/tasks.yaml`:

```yaml
- prompt: "Triage Defender incident 4410 - which alerts belong to it?"
  expect_tool: get_incident
  expect_args: { incident_id: "4410" }

- prompt: "Which hosts and accounts are involved in incident 2931?"
  expect_tool: get_incident
  expect_args: { incident_id: "2931" }

- prompt: "Show me the details of Defender incident 5120."
  expect_tool: get_incident
  expect_args: { incident_id: "5120" }
```

Update the two counts in `evals/test_combined.py`, the README tool list, and add a `get_incident` call to `scripts/live_smoke_defender.py` that uses the first id `list_incidents` returns. Run `uv run python scripts/gen_docs.py`.

- [ ] **Step 6: Gate** — `uv run pytest -q && uv run ruff check . && uv run mypy .`
- [ ] **Step 7: Commit** — `feat(defender): add get_incident, an incident with its own alerts and entities`

- [ ] **Step 8: Routing, after**

Rerun the six commands of Task 7 Step 3 and save them as `routing-after-*`. Compare task by task with the `before` files. Rule from the spec: on both deciding models, no tool loses more than one run in its tasks. If one does, reword the two ends of the collision (`get_incident` and the tool that lost calls), rerun everything, and commit the wording separately. Record the before and after rates in the commit message.

- [ ] **Step 9: Live check (needs the operator's go-ahead)**

Ask the operator. With their go-ahead and network access: `uv run python scripts/live_smoke_defender.py`. Check the shape, not only the absence of a crash: the alerts are those of the incident, and hosts and accounts appear where the portal shows them. Fix field-name mismatches with a test first. Without a go-ahead, skip and say in the hand-over that the tool is not live-checked.

---

### Task 9: Three lean skills, in two commits (branch `skills/lean-pilot`)

**Files:**
- Modify: `skills/defender/triage-incident/SKILL.md`
- Modify: `skills/cross-platform/triage-incident-cross-platform/SKILL.md`
- Modify: `skills/tenable/exposure-posture-review/SKILL.md`
- Modify: `skills/test_skills_valid.py`
- Regenerate: `docs/reference/skills.md` via `scripts/gen_docs.py`

**Interfaces:**
- Produces two commits whose hashes Task 11 passes to `--skills-ref`: **A** (lean text, no mention of `get_incident`) and **B** (the two triage skills use `get_incident`).

The format is in the spec, section 2.1: the four headings stay; `## Tools`, `## Discipline (small local models)` and `## Small models` go; frontmatter is unchanged except `version`, which becomes `2.0.0`.

Content for each skill. Keep every fact listed; drop what is not listed.

**`defender/triage-incident`, commit A** (body at most 250 words)
- *When to Use:* the asks that trigger it; the Defender server; read-only.
- *Procedure:* the goal (say what happened, to what, how sure, and what to do next). `list_incidents` is the source for which incidents are open, their severity, status and alert count. `list_alerts` is the source for alert titles, categories and techniques across the tenant.
- *Pitfalls:*
  - Both tools return only unresolved records by default; `state: "all"` is for history.
  - An empty result is an answer; consider a lower `severity_min` before saying there is nothing.
  - `critical` on an incident means a high-severity incident with more than three alerts.
  - DLP-policy incidents are common and often low-signal.
  - **Nothing these two tools return ties an alert, a host or an account to an incident. Do not assign them. Say that the link is not available from these tools.**
  - A `posture` finding about a permission or a rate limit is relayed, not retried.
  - Containment is not available here; say so.
- *Verification:* a good answer has, per incident: title, severity, status, alert count; then the open alerts as a separate list; then one recommended next step.

**`defender/triage-incident`, commit B** changes only what `get_incident` changes:
- *Procedure:* `get_incident` is the source for which alerts, hosts and accounts belong to one incident; use it for every incident you describe.
- *Pitfalls:* replace the bold item with: the alerts, hosts and accounts of an incident are exactly those `get_incident` returns; `list_alerts` is tenant-wide and says nothing about incidents. Add: the tool shows at most 25 alerts and 5 hosts or accounts per finding and says when there are more.
- *Verification:* per incident, also its alerts with techniques, and its hosts and accounts.

**`cross-platform/triage-incident-cross-platform`, commit A** (body at most 400 words)
- *When to Use:* as today, in three lines; the four servers.
- *Procedure:* the goal (one picture across four platforms for one incident). Source per fact: incident and alerts from Defender; whether an account is flagged from `list_risky_users`, its risk events from `list_risk_detections`; a host's sensor status from `get_sensor` and recent activity from `query_telemetry` scoped to that host; whether a technique is weakly defended from `get_weak_techniques`. One ordering constraint: the Entra and LimaCharlie pivots need an account or a host name, and the technique pivot needs a technique id, so the incident comes first.
- *Pitfalls:*
  - **The Defender tools here do not say which host or account an incident involves. If you do not have a name from a tool result, do not make the host or account pivot; say it could not be made.**
  - Joins across platforms are by name and are not guaranteed: a Defender device name and a LimaCharlie sensor host name can differ. An unresolved name is reported as unresolved, never swapped for a similar one.
  - An account that is absent from the risky list is "not currently flagged", not safe and not risky.
  - A technique absent from the weak list is not thereby well defended; say what the list covers.
  - Read-only; containment goes through the gated `isolate_host` flow.
- *Verification:* a good answer has: what happened; for each pivot either its result or a statement that it could not be made and why; confirmed facts kept apart from unconfirmed joins; one next step.

**`cross-platform/triage-incident-cross-platform`, commit B:** *Procedure* names `get_incident` as the source for the incident's alerts, hosts and accounts, and says the pivots use those names. The bold pitfall becomes: pivot only on the hosts and accounts `get_incident` returns.

**`tenable/exposure-posture-review`** (one text, commit A; body at most 250 words)
- *When to Use:* as today, in two lines.
- *Procedure:* the goal (exposure by severity, what to fix first, how far the picture can be trusted). Sources: totals and the per-severity breakdown from `get_vulnerability_summary`; the fix-first list from `list_top_vulnerabilities`; freshness from `list_scans`.
- *Pitfalls:*
  - A stale or missing scan means the counts may be out of date; state it as a caveat on every number it affects, and do not claim full coverage.
  - Severity and VPR are different rankings; say which one an ordering uses.
  - **Quote counts as the tools give them. If you add or divide, say so and show the parts.**
  - `affected_hosts` counts hosts for one plugin; summing it across plugins double-counts hosts.
- *Verification:* a good answer has: the per-severity counts; the top two or three items with plugin id, CVE if given, and affected hosts; the scan-freshness caveat or a statement that scans are current.

- [ ] **Step 1: Write the failing test** in `skills/test_skills_valid.py`

```python
LEAN_SKILLS = {  # skill directory -> body word cap; Phase 3 widens this to every skill
    "defender/triage-incident": 250,
    "tenable/exposure-posture-review": 250,
    "cross-platform/triage-incident-cross-platform": 400,
}
_REMOVED = ("## Tools", "## Discipline", "## Small models")

@pytest.mark.parametrize(("skill", "cap"), sorted(LEAN_SKILLS.items()))
def test_lean_skill_format(skill: str, cap: int):
    text = (SKILLS / skill / "SKILL.md").read_text()
    body = text.split("---", 2)[2]
    for heading in _REMOVED:
        assert heading not in body, f"{skill}: section '{heading}' is not part of a lean skill"
    for heading in ("## When to Use", "## Procedure", "## Pitfalls", "## Verification"):
        assert heading in body
    assert len(body.split()) <= cap, f"{skill}: body is {len(body.split())} words (cap {cap})"
    assert "mcp__" not in body and "mcp_f0" not in body, f"{skill}: runtime prefix in a lean skill"
```

(Use the file's existing name for the skills root if it is not `SKILLS`.)

- [ ] **Step 2: Run and see it fail** — `uv run pytest skills -q` (three failures)
- [ ] **Step 3: Commit A.** Rewrite the three skills without any mention of `get_incident`. `uv run python scripts/gen_docs.py`. Gate: `uv run pytest -q`. Commit: `refactor(skills): lean format for three pilot skills`. Note the hash as **A**.
- [ ] **Step 4: Commit B.** Apply the two "commit B" edits. Check that `evals/scenarios/*triage*` still load (`uv run pytest evals -q`). `gen_docs.py` again. Commit: `refactor(skills): triage skills take incident membership from get_incident`. Note the hash as **B**.

---

### Task 10: The judging rule as code

**Files:**
- Create: `evals/pilot_verdict.py`
- Test: `evals/tests/test_pilot_verdict.py`

**Interfaces:**
- Consumes: the results structure from Task 6 (`cells[cell_key(tag, scenario, arm)]`).
- Produces:
  ```python
  def pooled(results: dict, tag: str, arm: str, scenarios: Sequence[str]) -> dict
      # run-weighted mean of coverage, goal_rate, grounded_rate, attribution right/wrong;
      # median of the per-cell median_seconds and median_completion_tokens
  def lean_text_verdict(results: dict, deciding: Sequence[str], scenarios: Sequence[str],
                        current: str = "current", lean: str = "lean") -> dict
      # {"passes": bool, "per_model": {tag: {"no_worse": bool, "better": bool, "reasons": [str]}}}
  def tool_verdict(results: dict, deciding: Sequence[str], scenarios: Sequence[str],
                   lean: str = "lean", tool: str = "lean+tool") -> dict
  ```
  and `python -m evals.pilot_verdict --date <date>` prints both verdicts with their reasons.
- Thresholds, copied from the spec's section 2.4:
  - *No worse:* pooled coverage, goal and grounded each at least the current arm's minus 0.10; no single scenario lower by more than 0.20 on any of the three; pooled `wrong` attribution not higher by more than 0.10.
  - *Better:* pooled grounded higher by at least 0.10, or median completion tokens lower by at least 20%, or median seconds lower by at least 20%.
  - The lean text passes when both deciding models are no worse and better.
  - *Tool, attribution half:* on both deciding models, pooled `right` at least 0.30 above the lean arm's and pooled `wrong` not higher. (The routing half is judged in Task 8 Step 8.)
- A missing cell for a deciding model makes the verdict `passes: False` with the reason `missing cell <key>`. A cell with `errors == runs` counts as missing.

- [ ] **Step 1: Write the failing tests** — build small `results` dicts by hand and assert:
  - equal arms: `no_worse` true, `better` false, `passes` false;
  - lean with grounded +0.10 on both models: `passes` true;
  - lean with tokens −20% on one model only: `passes` false, and the reason names the other model;
  - one scenario down 0.30 on goal while the pool is within 0.10: `no_worse` false;
  - `wrong` attribution up 0.20: `no_worse` false;
  - a missing lean cell: `passes` false with `missing cell` in the reasons;
  - tool arm: `right` 0.0 to 0.9 with `wrong` not higher passes; `right` +0.20 fails.
- [ ] **Step 2: Run and see them fail** — `uv run pytest evals/tests/test_pilot_verdict.py -q`
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Gate** — `uv run pytest -q && uv run ruff check .`
- [ ] **Step 5: Commit** — `feat(evals): compute the pilot verdict from the results file`

---

### Task 11: Run the arms, audit, judge, report

Operational.

**Interfaces:**
- Consumes: commits **A** and **B** (Task 9), the runner (Task 6), the verdict (Task 10), the `current` cells from Task 7 (same results file, via `--date`).

- [ ] **Step 1: The `lean` arm, on tools as on `main`**

`git checkout evals/answer-instrument` (a clean tree; `uv sync` if the lock changed). For each model, with the run counts of Task 7 Step 2:

```bash
uv run python -m evals.agentic_scorecard --base-url http://127.0.0.1:8080/v1 \
  --models-file evals/models-reasoning.yaml --models <M> --arm lean --skills-ref <A> \
  --scenarios '*-rich' --runs 10 --timeout 900 --max-tokens 16000 --date <baseline date>
```

then the `--scenarios '*' --runs 5` pass. Only the three pilot skills changed at **A**; cells for other skills may be skipped with a narrower glob.

- [ ] **Step 2: The `lean+tool` arm**

`git checkout skills/lean-pilot`. Same commands with `--arm lean+tool` and no `--skills-ref`, for the two triage skills' scenarios (`--scenarios '*triage*'`).

- [ ] **Step 3: Audit top-up**

Ten more answers, from the `lean` and `lean+tool` arms, labelled by a fresh agent as in Task 7 Step 4, with disagreements again ruled on by the operator. Fix any confirmed false-alarm class with a test, then `--rescore --date <baseline date>`.

- [ ] **Step 4: Judge**

Run: `uv run python -m evals.pilot_verdict --date <baseline date>`
Record both verdicts, with their reasons, below the marker in `evals/AGENTIC.md`, next to the regenerated table. Report the reference rows too, as information.

- [ ] **Step 5: Act on the verdicts, as the spec's section 2.5 says**

| Lean text | Tool | What is proposed for merging |
|---|---|---|
| passes | passes | branches 2 and 3 as they are |
| passes | fails | branch 3 reset to commit **A**; branch 2 not merged |
| fails | passes | branch 2, plus one commit on it that makes the smallest edit to the current `triage-incident` skill pointing to `get_incident`; branch 3 not merged |
| fails | fails | neither |

- [ ] **Step 6: Commit and hand over** — `docs(evals): pilot results for lean skills and get_incident`. Give the operator: the table, both verdicts with reasons, the audit summary, whether `get_incident` was live-checked, the three branch heads, and what the table above proposes. Push nothing. Phase 3 is planned only after they have read the numbers.
