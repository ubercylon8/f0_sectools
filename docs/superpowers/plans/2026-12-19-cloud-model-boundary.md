# Cloud-Model Boundary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An opt-in `F0_MODEL_BOUNDARY=cloud` mode in which every MCP tool result is logged locally before it is returned and every gated write is refused on its first call.

**Architecture:** A new `core/f0_sectools_core/egress/` package holds the mode switch and the log. `guarded_tool` (already beneath every `@mcp.tool()`) calls the log; `core/gating` gains a refusal helper that the five gated call sites ask first, plus a backstop in `GatedAction._authorize`. Servers change only at those call sites and in `main()`.

**Tech Stack:** Python 3.11+, `uv`, `pytest` + `pytest-asyncio` (`asyncio_mode = "auto"`), `respx` for HTTP fakes, `ruff`, `mypy --strict` on `core/` and server packages.

**Spec:** `docs/superpowers/specs/2026-12-19-cloud-model-boundary-design.md`. Read it before any task.

## Global Constraints

- With `F0_MODEL_BOUNDARY` unset, empty or `local`, every tool's output is byte-identical to today's and no file or directory is created.
- Any other value is `cloud`. Comparison is on the stripped, lower-cased value.
- All logic lives in `core/` (Critical Rule 6). A server may only call it.
- Tool names, docstrings, argument schemas and the tool list do not change. `uv run python scripts/gen_docs.py` must produce no diff from Tasks 1 to 5.
- The mode and both directories are read from the environment **on each call**, never cached at import, so tests can set them with `monkeypatch.setenv`.
- Log `args` pass through `redact_obj` before they are written.
- The log is local only. No network call is added anywhere.
- The repo's docs name no vendor's contract terms.
- No live platform call in any step. No `git push`. Every commit ends with the trailer `Co-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>`; use `git commit -F <file>` when a message contains backticks.
- No figure from a real tenant in code, tests, docs or commit messages; invent example values.
- Hard gates before the last commit: `uv run pytest`, `uv run ruff check .`, `uv run mypy .`.

## Review Focus

Inputs the spec implies but does not list as tests. Each has a test in the task named.

1. **The variable typed loosely** (`Cloud`, `" cloud "`, `LOCAL`, empty string, `clod`). Expected: `LOCAL` and empty are local; the rest are cloud. Task 1.
2. **Arguments that are positional or not JSON-serialisable** (a `datetime`, a `Path`). Expected: the line is still written, arguments named, values stringified. Tasks 1 and 2.
3. **Ten server processes appending to one log at once.** Expected: every line parses; none interleave. Task 1.
4. **The payload store fails when the log itself is writable** (`F0_EGRESS_LOG_PAYLOAD=true`, payload directory not writable). Expected: the result is withheld and no log line claims a payload that was not stored. Tasks 1 and 2.
5. **A gated tool called in `cloud` with the write flag off.** Expected: the cloud refusal, not the "set `<PLATFORM>_ALLOW_WRITE=true` and retry" advice. Task 4.

## File Structure

| File | Responsibility |
|---|---|
| `core/f0_sectools_core/egress/__init__.py` (create) | Package docstring only |
| `core/f0_sectools_core/egress/mode.py` (create) | Read the switch; the start-up line |
| `core/f0_sectools_core/egress/log.py` (create) | Canonical form, the log line, the optional payload store |
| `core/f0_sectools_core/redaction/boundary.py` (modify) | Call the log from `guarded_tool`; the withheld finding |
| `core/f0_sectools_core/gating/cloud.py` (create) | `cloud_refusal`, the finding a gated tool returns in `cloud` |
| `core/f0_sectools_core/gating/actions.py` (modify) | `CloudBoundaryDenied`; backstop in `_authorize` |
| `servers/defender-mcp/f0_defender_mcp/tools.py`, `servers/projectachilles-actions-mcp/f0_pa_actions_mcp/tools.py` (modify) | Ask `cloud_refusal` first |
| ten `servers/*/f0_*/server.py` (modify) | `main()` calls `announce_boundary` |
| `core/tests/test_egress.py` (create); `core/tests/test_tool_boundary.py`, `core/tests/test_gating.py`, server tests (modify) | Contract tests |

---

### Task 1: The switch and the log

**Files:**
- Create: `core/f0_sectools_core/egress/__init__.py`, `core/f0_sectools_core/egress/mode.py`, `core/f0_sectools_core/egress/log.py`
- Test: `core/tests/test_egress.py`

**Interfaces:**
- Consumes: `redact_obj` from `f0_sectools_core.redaction.redact`.
- Produces, in `egress/mode.py`:
  - `ENV_VAR = "F0_MODEL_BOUNDARY"`
  - `def model_boundary() -> Literal["local", "cloud"]`
  - `def is_cloud() -> bool`
  - `def announce_boundary(server: str) -> None`
- Produces, in `egress/log.py`:
  - `def egress_dir() -> Path` (`$F0_EGRESS_DIR`, default `~/.f0sectools/egress`)
  - `def canonical_payload(findings: list[dict[str, Any]]) -> bytes`
  - `def record_egress(server: str, tool: str, args: Mapping[str, Any], findings: list[dict[str, Any]]) -> None` (raises on any failure; never swallows)

- [ ] **Step 1: Write the failing tests** in `core/tests/test_egress.py`. Every test sets `F0_EGRESS_DIR` to `tmp_path` with `monkeypatch`.

```python
@pytest.mark.parametrize("value,expected", [
    (None, "local"), ("", "local"), ("local", "local"), ("LOCAL", "local"),
    (" local ", "local"), ("cloud", "cloud"), ("Cloud", "cloud"),
    (" cloud ", "cloud"), ("clod", "cloud"), ("true", "cloud"),
])
def test_model_boundary_values(monkeypatch, value, expected): ...
    # None means delenv; assert model_boundary() == expected and is_cloud() == (expected == "cloud")

def test_canonical_payload_is_compact_sorted_utf8():
    assert canonical_payload([{"b": "ñ", "a": 1}]) == '[{"a":1,"b":"ñ"}]'.encode("utf-8")

def test_record_writes_one_line_with_the_spec_fields(tmp_path, monkeypatch):
    findings = [{"title": "t", "severity": "info"}]
    record_egress("defender", "list_incidents", {"limit": 5}, findings)
    line = json.loads((tmp_path / "egress.log").read_text().splitlines()[0])
    body = canonical_payload(findings)
    assert set(line) == {"ts", "server", "tool", "args", "findings", "bytes", "sha256"}
    assert (line["server"], line["tool"], line["args"]) == ("defender", "list_incidents", {"limit": 5})
    assert (line["findings"], line["bytes"]) == (1, len(body))
    assert line["sha256"] == hashlib.sha256(body).hexdigest()
    assert line["ts"].endswith("+00:00")

def test_empty_result_is_logged_with_zero_findings(...)        # findings == 0, bytes == 2
def test_secret_named_argument_is_redacted(...)                # args {"confirmation_token": "abc123"} -> value == REDACTED; "abc123" not in file text
def test_unserialisable_argument_is_stringified(...)           # args {"since": datetime(2026, 1, 2), "p": Path("/x")} -> line written, values are str
def test_payload_not_stored_by_default(...)                    # no tmp_path / "payloads"
def test_payload_stored_on_request(...)                        # F0_EGRESS_LOG_PAYLOAD=true -> payloads/<sha256>.json bytes == canonical_payload(findings)
def test_payload_failure_raises_and_writes_no_line(...)        # make tmp_path/"payloads" a regular file; pytest.raises(OSError); egress.log absent or empty
def test_unwritable_log_raises(...)                            # F0_EGRESS_DIR points at a regular file; pytest.raises(OSError)
def test_log_and_dir_are_private(...)                          # dir mode & 0o077 == 0, file mode & 0o077 == 0
def test_concurrent_appends_do_not_interleave(...)             # 20 threads x 25 calls; 500 lines, each json.loads cleanly
def test_announce_is_silent_when_local(capsys, monkeypatch)    # stderr == ""
def test_announce_names_the_mode_when_cloud(capsys, monkeypatch, tmp_path):
    # stderr is exactly one line; contains "defender", "F0_MODEL_BOUNDARY=cloud",
    # "gated writes are refused", and str(tmp_path / "egress.log"); stdout == ""
```

- [ ] **Step 2: Run them and see them fail**

Run: `uv run pytest core/tests/test_egress.py -q`
Expected: collection error, `No module named 'f0_sectools_core.egress'`.

- [ ] **Step 3: Implement `mode.py`.** `announce_boundary` writes to `sys.stderr` only (stdout is the MCP stdio channel), and only when `is_cloud()`.

- [ ] **Step 4: Implement `log.py`.** Decisions the tests do not fix:
  - Canonical form: `json.dumps(findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`.
  - `args` are `redact_obj(dict(args))`, serialised with `default=str`.
  - `ts` is `datetime.now(timezone.utc).isoformat()`.
  - Order: create the directory (`0o700`); if `F0_EGRESS_LOG_PAYLOAD` is one of `1/true/yes/on` (case-insensitive), write `payloads/<sha256>.json` (`0o600`) first; then append the line with **one** `os.write` on a descriptor opened `O_WRONLY | O_APPEND | O_CREAT`, mode `0o600`.

- [ ] **Step 5: Run the tests**

Run: `uv run pytest core/tests/test_egress.py -q && uv run ruff check core && uv run mypy core`
Expected: all pass, no findings.

- [ ] **Step 6: Commit**

```bash
git add core/f0_sectools_core/egress core/tests/test_egress.py
git commit -m "feat(core): model-boundary switch and local egress log"
```

---

### Task 2: Log every tool result before it is returned

**Files:**
- Modify: `core/f0_sectools_core/redaction/boundary.py` (the `wrapper` inside `guarded_tool`, and `__all__`)
- Test: `core/tests/test_tool_boundary.py`

**Interfaces:**
- Consumes: `is_cloud`, `record_egress` from Task 1.
- Produces: `def egress_withheld_finding(source: str, capability: str, exc: BaseException) -> Finding` in `boundary.py`.

- [ ] **Step 1: Write the failing tests** (append to `core/tests/test_tool_boundary.py`):

```python
async def test_local_returns_the_same_object_and_writes_nothing(tmp_path, monkeypatch):
    # F0_MODEL_BOUNDARY unset, F0_EGRESS_DIR=tmp_path/"e"; tool returns a module-level list `out`
    # assert (await tool()) is out; assert not (tmp_path / "e").exists()

async def test_cloud_logs_one_line_matching_the_returned_payload(tmp_path, monkeypatch):
    # @guarded_tool("defender") async def list_things(limit: int = 5, name: str = "") -> ...
    # await list_things(7, name="x")   # one positional, one keyword
    # line: server "defender", tool "list_things", args {"limit": 7, "name": "x"},
    #       sha256 == sha256(canonical_payload(result)), findings == len(result)

async def test_cloud_logs_the_error_finding_too(...)
    # tool raises RuntimeError; result title contains "temporarily unavailable";
    # exactly one line, and its sha256 matches the returned error payload

async def test_cloud_withholds_the_result_when_the_log_cannot_be_written(tmp_path, monkeypatch):
    # F0_EGRESS_DIR -> a regular file. Tool returns [{"title": "SECRET-HOST-01"}].
    # result is one finding; "SECRET-HOST-01" not in json.dumps(result);
    # title contains "temporarily unavailable" and "withheld";
    # evidence keys == ["error_type"]

async def test_cloud_withholds_when_only_the_payload_store_fails(...)   # Review Focus 4
async def test_cancellation_still_propagates_in_cloud(...)             # asyncio.CancelledError re-raised, no line written
```

- [ ] **Step 2: Run and see them fail**

Run: `uv run pytest core/tests/test_tool_boundary.py -q`
Expected: the six new tests fail; the existing ones pass.

- [ ] **Step 3: Implement.** In `wrapper`: compute the result as today (the tool's return, or the redacted unexpected-error finding). If `is_cloud()`, name the arguments with `inspect.signature(fn).bind_partial(*args, **kwargs).arguments`, call `record_egress(source, fn.__name__, arguments, result)`, and on **any `Exception`** from it return `[redact_finding(egress_withheld_finding(source, fn.__name__, exc)).model_dump()]` instead of the result. When not cloud, return the result object untouched.

`egress_withheld_finding`: `finding_type` posture, severity info, entity `tenant`/`source`, title exactly `f"{capability} temporarily unavailable — result withheld, egress log not writable"`, evidence only `error_type` (the exception text is left out on purpose: this finding is the one thing returned without a log line, so it carries no data), recommended action: fix space and permissions on `$F0_EGRESS_DIR`, or work from a session started without `F0_MODEL_BOUNDARY=cloud`.

- [ ] **Step 4: Run the tests**

Run: `uv run pytest core/tests -q && uv run mypy core`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add core/f0_sectools_core/redaction/boundary.py core/tests/test_tool_boundary.py
git commit -m "feat(core): in cloud mode, log each tool result before returning it"
```

---

### Task 3: The gate refuses in cloud

**Files:**
- Create: `core/f0_sectools_core/gating/cloud.py`
- Modify: `core/f0_sectools_core/gating/actions.py` (`_authorize`, near line 258; new exception beside `GateDenied`)
- Test: `core/tests/test_gating.py`

**Interfaces:**
- Consumes: `is_cloud` from Task 1.
- Produces:
  - `class CloudBoundaryDenied(GateDenied)` in `gating/actions.py`
  - `def cloud_refusal(source: str, action_name: str) -> Finding | None` in `gating/cloud.py`: `None` when local; in cloud, the finding a gated tool returns.

- [ ] **Step 1: Write the failing tests** (append to `core/tests/test_gating.py`, using its `_gate(tmp_path, enabled, confirm_mode)` helper):

```python
def test_cloud_refuses_a_valid_token_and_leaves_it_valid(tmp_path, monkeypatch):
    g = _gate(tmp_path, enabled=True)
    tok = g.token_store.issue(g.name, "dev-1")
    ran = []
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with pytest.raises(CloudBoundaryDenied):
        g.execute(target="dev-1", actor="a", token=tok, run=lambda: ran.append(1))
    assert ran == []
    assert not (tmp_path / "a.log").exists()
    assert g.token_store.consume(g.name, "dev-1", tok) is True      # not burned

def test_cloud_refuses_a_stored_approval_and_leaves_it(...)   # approvals.approve(...); raises; has_approval still True
def test_cloud_refuses_chat_confirm(...)                      # confirm_mode="chat", token == target; raises; ran == []
def test_cloud_refusal_takes_precedence_over_the_disabled_message(...)  # enabled=False -> CloudBoundaryDenied, not plain GateDenied text
async def test_cloud_refuses_execute_async(...)
def test_cloud_refusal_is_none_when_local(monkeypatch)        # cloud_refusal("defender", "defender.isolate_host") is None

def test_cloud_refusal_finding(monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    f = cloud_refusal("defender", "defender.isolate_host")
    assert f.source == "defender" and f.finding_type is FindingType.action and f.severity is Severity.info
    assert f.title == ("Action defender.isolate_host not taken: gated writes are refused "
                       "while tool results go to a hosted model")
    assert [(e.key, e.value) for e in f.evidence] == [("model_boundary", "cloud")]
    assert f.recommended_action.gated_action == "defender.isolate_host"
    assert "ALLOW_WRITE" not in f.recommended_action.summary
    assert "do not retry" in f.recommended_action.summary.lower()
```

- [ ] **Step 2: Run and see them fail**

Run: `uv run pytest core/tests/test_gating.py -q`
Expected: import error on `CloudBoundaryDenied` / `cloud_refusal`.

- [ ] **Step 3: Implement.** `_authorize` raises `CloudBoundaryDenied` as its **first** statement when `is_cloud()`, before the `enabled` check. `cloud_refusal`'s recommended action: perform the action in the vendor console, or from a session started without `F0_MODEL_BOUNDARY=cloud`; do not retry here. `confidence="high"`. No entity (the target is not resolved yet).

- [ ] **Step 4: Run the tests**

Run: `uv run pytest core/tests/test_gating.py -q && uv run mypy core`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add core/f0_sectools_core/gating core/tests/test_gating.py
git commit -m "feat(gating): refuse every gated action when the model boundary is cloud"
```

---

### Task 4: Gated tools ask first

**Files:**
- Modify: `servers/defender-mcp/f0_defender_mcp/tools.py` (`_run_machine_action`, line 665)
- Modify: `servers/projectachilles-actions-mcp/f0_pa_actions_mcp/tools.py` (`run_test` 141, `schedule_test` 304, `set_schedule_status` 395, `cancel_tasks` 463)
- Test: `servers/defender-mcp/tests/test_tools.py`; `servers/projectachilles-actions-mcp/tests/test_run_test.py`, `test_schedule_test.py`, `test_schedule_status.py`, `test_cancel_tasks.py`

**Interfaces:**
- Consumes: `cloud_refusal(source, action_name) -> Finding | None` from Task 3.

- [ ] **Step 1: Write the failing tests.** One per tool, in that tool's existing test file, built from the file's own `_gate` helper and `respx` router. Defender shown; the four ProjectAchilles tests have the same assertions with `source == "projectachilles"`, called with arguments the file's existing "executes" test uses.

```python
async def test_isolate_host_cloud_refuses_on_first_call_no_call_no_request(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_MODEL_BOUNDARY", "cloud")
    with respx.mock(assert_all_called=False) as router:
        _token(router)
        router.post(SEC + "/machines/dev-1/isolate")
        gate = _gate(tmp_path, enabled=True)
        async with _sec_client() as sec:
            findings = await isolate_host(sec, gate, "dev-1", "suspected c2")
        assert len(router.calls) == 0                     # no platform call of any kind
    assert len(findings) == 1
    assert "refused while tool results go to a hosted model" in findings[0].title
    assert gate.approvals.list_pending() == []            # no watcher request

async def test_isolate_host_cloud_refuses_with_a_valid_token(...)   # token issued first; still consumable after
async def test_release_host_cloud_refuses(...)
async def test_isolate_host_cloud_with_flag_off_gives_the_cloud_refusal(...)   # Review Focus 5:
    # _gate(tmp_path, enabled=False); "ALLOW_WRITE" not in findings[0].recommended_action.summary
```

For `cancel_tasks` add both forms (a single `task_id`, and a bulk status filter) because the bulk form lists tasks before the gate today.

- [ ] **Step 2: Run and see them fail**

Run: `uv run pytest servers/defender-mcp servers/projectachilles-actions-mcp -q`
Expected: the new tests fail (an intent finding is returned, or a resolve call is recorded).

- [ ] **Step 3: Implement.** The first statement of `_run_machine_action` and of each of the four ProjectAchilles tools, before argument checks, resolution and any `await`:

```python
if (refused := cloud_refusal(_SOURCE, gate.name)) is not None:
    return [refused]
```

(`"defender"` in the Defender file, which has no `_SOURCE` constant.) Leave `_gate_refusal` and `_refusal` unchanged.

- [ ] **Step 4: Run the tests, and confirm the reference docs did not move**

Run: `uv run pytest servers/defender-mcp servers/projectachilles-actions-mcp -q && uv run mypy . && uv run python scripts/gen_docs.py && git status --short docs/reference`
Expected: all pass; no output from `git status`.

- [ ] **Step 5: Commit**

```bash
git add servers/defender-mcp servers/projectachilles-actions-mcp
git commit -m "feat(defender,pa-actions): gated tools refuse on the first call in cloud mode"
```

---

### Task 5: The start-up line

**Files:**
- Modify: `main()` in all ten `servers/*/f0_*/server.py`
- Test: `core/tests/test_tool_boundary.py`

**Interfaces:**
- Consumes: `announce_boundary(server: str) -> None` from Task 1.

- [ ] **Step 1: Write the failing tests.** Reuse the server list that parametrises `test_every_registered_tool_is_guarded`.

```python
def test_every_server_main_announces_the_boundary(server):
    # ast-parse the server.py; find FunctionDef "main"; its body's first statement is a call
    # to `announce_boundary` with one string argument, and a later statement calls `mcp.run`

def test_importing_a_server_in_cloud_prints_nothing(tmp_path):
    env = {**os.environ, "F0_MODEL_BOUNDARY": "cloud", "F0_EGRESS_DIR": str(tmp_path)}
    r = subprocess.run([sys.executable, "-c", "import f0_tenable_mcp.server"],
                       env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and r.stderr == "" and r.stdout == ""
    assert list(tmp_path.iterdir()) == []
```

- [ ] **Step 2: Run and see the first fail**

Run: `uv run pytest core/tests/test_tool_boundary.py -q`
Expected: ten failures of `test_every_server_main_announces_the_boundary`.

- [ ] **Step 3: Implement.** In each `main()`, `announce_boundary("<source>")` before `mcp.run()`, where `<source>` is the string that server already passes to `guarded_tool`. The two ProjectAchilles servers both pass `"projectachilles"`; keep that, so the log's `server` field matches the findings' `source` (the tool name tells the two apart).

- [ ] **Step 4: Run the tests**

Run: `uv run pytest core/tests/test_tool_boundary.py integrations -q && uv run mypy .`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add servers/*/f0_*/server.py core/tests/test_tool_boundary.py
git commit -m "feat(servers): say at start-up when the model boundary is cloud"
```

---

### Task 6: Wiring, corrections and docs

**Files:**
- Modify: `examples/mcp/claude-code.mcp.json`, `examples/mcp/README.md`
- Modify: `scripts/gen_report.py` (module docstring), `skills/reports/generate-report/SKILL.md` (`## Pitfalls`)
- Modify: `docs/explanation/security-model.md`, `README.md`, `docs/user-guide/faq.md`, `docs/user-guide/runtimes/claude-code.md`, `docs/user-guide/runtimes/{hermes,opencode,pi,lm-studio,open-webui}.md`, `CLAUDE.md`, `CHANGELOG.md`
- Regenerate: `docs/reference/` via `scripts/gen_docs.py`

- [ ] **Step 1: Wiring.** Add `"env": {"F0_MODEL_BOUNDARY": "cloud"}` to the server entry in `examples/mcp/claude-code.mcp.json`. In `examples/mcp/README.md`, note under the generic `mcp.json` that it leaves the variable unset and that a client whose model is hosted should set it to `cloud`. Do not add the variable to `examples/mcp/mcp.json`, `integrations/pi/mcp.json`, `opencode.json` or the Hermes templates.

- [ ] **Step 2: Corrections.** `scripts/gen_report.py` docstring: replace "Local-only; nothing leaves the host." with a sentence saying the script makes no call except to the configured platforms, and that output a hosted model reads from it does leave the host and is not in the egress log. `generate-report` skill: one pitfall line saying the same about step 3. Leave the frontmatter alone.

- [ ] **Step 3: Find out how each runtime hands the variable to its servers.** Read each runtime's own documentation for local (stdio) MCP servers; do not launch a runtime against a tenant. For Claude Code, `claude mcp add --help` shows `-e, --env <env...>`. Write, per runtime guide, the per-server `env` form as the way that always works; mention prefixing the runtime's launch command only where that runtime's documentation says child servers inherit its environment. Every guide also says: the variable must be in the process environment and has no effect inside a `.env.<platform>` file.

- [ ] **Step 4: `docs/explanation/security-model.md`.** Summary bullet "Nothing leaves the host" gains "by default" and a pointer. The threat table's data-exfiltration row names the mode as the opt-in exception. Add a section "Running behind a hosted model (opt-in)" covering, from the spec: what the switch is and that it is a declaration, not detection; the three changes; the log's fields and location; the hash recipe below; `F0_EGRESS_LOG_PAYLOAD`; that the guarantees cover the MCP tool surface only and are complete only if the hosted model has no shell or is denied `scripts/`; credential placement with `$F0_SECTOOLS_ENV_DIR`; what to require of a provider, naming no vendor. Add the mode to "Verifying the claims yourself".

Hash recipe, as it must appear:

```bash
python - <<'EOF'
import hashlib, json, sys
findings = json.load(open(sys.argv[1]))          # the list of findings one call returned
body = json.dumps(findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
print(len(body), hashlib.sha256(body).hexdigest())
EOF
```

with the sentence that a hash of raw transcript bytes will not match, because the MCP SDK sends each finding as its own indented block.

- [ ] **Step 5: The remaining docs.** `README.md`: one sentence after the "no frontier cloud API" line, linking the new section. `docs/user-guide/faq.md`: the "Can I use it with Claude or another frontier model instead?" answer says to set the switch and links the section. `docs/user-guide/runtimes/claude-code.md`: the `claude mcp add` commands gain `-e F0_MODEL_BOUNDARY=cloud`, with one sentence on why it is unconditional there. `CLAUDE.md`: a short "Cloud-model boundary" section after "Gated Write Actions" (what it is, that logic stays in `core/`, that the tool surface must not fork), a Quick Reference row, and `egress/` in the Architecture tree. `CHANGELOG.md`: an entry under the unreleased heading.

- [ ] **Step 6: Regenerate and run every gate**

Run: `uv run python scripts/gen_docs.py && uv run pytest -q && uv run ruff check . && uv run mypy .`
Expected: all pass. `git status --short docs/reference` shows only what the skill edit caused.

- [ ] **Step 7: Check the text for leftovers**

Run: `git diff main --stat && git diff main | grep -n -i -E "nothing leaves the host|no cloud API"`
Expected: every remaining "nothing leaves the host" is qualified or describes the servers themselves. Read the diff once for any figure taken from a real tenant.

- [ ] **Step 8: Commit**

```bash
git add examples/mcp scripts/gen_report.py skills/reports/generate-report/SKILL.md docs README.md CLAUDE.md CHANGELOG.md
git commit -m "docs: the opt-in cloud-model boundary, its limits, and how to switch it on"
```

Report the commit hashes and stop. Pushing and opening the pull request wait for the operator's word.
