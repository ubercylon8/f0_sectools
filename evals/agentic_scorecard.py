"""Skill x model x arm matrix for the agentic (multi-step) eval — sibling of scorecard.py.

Runs every scenario in evals/scenarios/ against the models in a models file, once per
"arm" (a label for which skill text the run used), scoring coverage, goal, grounding and
attribution, and renders evals/AGENTIC.md. Resumable, date-stamped JSON in
evals/results/, written atomically after every cell. `--rescore` recomputes the scores
from the stored run details with no model call. Local-only; never run in CI. Evict
models between runs on a memory-constrained box (see evals/README.md).
"""
from __future__ import annotations

import argparse
import asyncio
import copy
import json
import os
import statistics
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import httpx

from .agentic import (
    REPO_ROOT,
    SCENARIOS_DIR,
    load_scenario,
    load_skill_body,
    resolve_ref,
    run_scenario,
    score_run,
)
from .run import AgentRun, ModelClient, ToolResult
from .scorecard import load_models  # reuse the models.yaml loader


async def _query_vram_gb(base_url: str, tag: str) -> float | None:
    """Read the resident VRAM footprint of `tag` from Ollama's /api/ps (in GB).
    Call this while the model is still loaded. Returns None if unavailable."""
    ps_url = base_url.rstrip("/").removesuffix("/v1") + "/api/ps"
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            resp = await c.get(ps_url)
            for m in resp.json().get("models", []):
                if m.get("name") == tag:
                    return round(m.get("size_vram", 0) / 1e9, 1)
    except (httpx.HTTPError, ValueError, KeyError):
        return None
    return None

EVALS = Path(__file__).resolve().parent
RESULTS_DIR = EVALS / "results"
AGENTIC_MD = EVALS / "AGENTIC.md"
DEFAULT_ARM = "current"
_FINDINGS_MARKER = (
    "<!-- findings below: hand-annotated, "
    "preserved when the table is regenerated -->"
)
_DASH = "–"


def parse_temperature(text: str) -> str | float:
    """`server` (leave the key out of the request) or a number >= 0."""
    if text.strip().lower() == "server":
        return "server"
    try:
        value = float(text)
    except ValueError:
        value = -1.0
    if not value >= 0:  # also rejects nan
        raise argparse.ArgumentTypeError(
            f"must be 'server' or a number >= 0, got {text!r}")
    return value


def _temperature_label(value: object) -> str:
    return "server default" if value == "server" else f"{value:g}" if isinstance(
        value, int | float) else str(value)


def cell_key(tag: str, scenario: str, arm: str = DEFAULT_ARM) -> str:
    return f"{tag}::{scenario}::{arm}"


def _split_key(key: str) -> tuple[str, str, str]:
    tag, scenario, arm = key.split("::", 2)
    return tag, scenario, arm


# --- results file: load / save / merge ------------------------------------------------

def load_results(path: Path) -> dict:
    """Read a results file. A file written before arms existed has two-part cell keys
    (`tag::scenario`); they are read as arm `current`. This is the only place that knows."""
    if not path.exists():
        return {}
    results = json.loads(path.read_text())
    cells = results.get("cells", {})
    if any(k.count("::") == 1 for k in cells):
        results["cells"] = {
            (k if k.count("::") >= 2 else f"{k}::{DEFAULT_ARM}"): v for k, v in cells.items()}
    return results


def _atomic_write_text(path: Path, text: str) -> None:
    """Write-to-temp-then-rename, so an interrupted run never leaves a truncated file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def save_results(results: dict, path: Path) -> None:
    _atomic_write_text(path, json.dumps(results, indent=2, default=str))


def merge_models(results: dict, file_models: list[dict]) -> None:
    """Set results["models"] to every model that has a cell: models-file order first,
    then any stored model the file no longer lists. One model per command must never drop
    an earlier model's column."""
    with_cells = {_split_key(k)[0] for k in results.get("cells", {})}
    merged = [m for m in file_models if m["tag"] in with_cells]
    known = {m["tag"] for m in merged}
    for m in results.get("models", []):
        if m["tag"] in with_cells and m["tag"] not in known:
            merged.append(m)
            known.add(m["tag"])
    results["models"] = merged


def tools_sha() -> str:
    """`git rev-parse HEAD`, with `+dirty` when the working tree has changes. The
    generated scoreboard is ignored: the runner itself rewrites it after every cell."""
    def git(*a: str) -> str:
        return subprocess.run(  # noqa: S603 - argument list, no shell
            ["git", *a], cwd=REPO_ROOT, capture_output=True, text=True, check=True,  # noqa: S607
        ).stdout.strip()
    sha = git("rev-parse", "HEAD")
    return sha + ("+dirty" if git("status", "--porcelain", "--", ".", ":!evals/AGENTIC.md") else "")


# --- scoring a cell ------------------------------------------------------------------

def _tool_result_dict(r: ToolResult | dict) -> dict:
    if isinstance(r, dict):
        return {"name": r["name"], "args": r["args"], "result": r["result"]}
    return {"name": r.name, "args": r.args, "result": r.result}


def _detail(scored: dict) -> dict:
    return {
        "answer": scored["answer"],
        "trajectory": list(scored["trajectory"]),
        "tool_results": [_tool_result_dict(r) for r in scored["tool_results"]],
        "unsupported_names": list(scored["unsupported_names"]),
        "unsupported_numbers": list(scored["unsupported_numbers"]),
        "attribution_lines": dict(scored["attribution_lines"]),
        "fact_lines": dict(scored.get("fact_lines") or {}),
        "error": scored["error"],
        "seconds": scored["seconds"],
        "completion_tokens": scored["completion_tokens"],
    }


def summarise(scored: list[dict]) -> dict:
    """One cell from its runs. Coverage, goal, seconds and tokens cover every run;
    grounded and attribution rates cover only the runs that did not error."""
    n = len(scored)
    ok = [r for r in scored if not r["error"]]
    grounded = [r for r in ok if r["grounded"] is not None]
    attributed = [r for r in ok if r["attribution"] is not None]
    tokens = [r["completion_tokens"] for r in scored if r["completion_tokens"] is not None]
    attribution = None
    if attributed:
        attribution = {k: sum(1 for r in attributed if r["attribution"] == k) / len(attributed)
                       for k in ("right", "declined", "wrong")}
    facts: dict[str, dict[str, int]] = {}
    for r in ok:
        for key, verdict in (r.get("fact_lines") or {}).items():
            if key != "overall":
                counts = facts.setdefault(key, {"right": 0, "declined": 0, "wrong": 0})
                counts[verdict] += 1
    cell = {
        "coverage": sum(r["coverage"] for r in scored) / n,
        "goal_rate": sum(1.0 for r in scored if r["goal_reached"]) / n,
        "grounded_rate": (sum(1.0 for r in grounded if r["grounded"]) / len(grounded)
                          if grounded else None),
        "attribution": attribution,
        "median_seconds": statistics.median(r["seconds"] for r in scored),
        "median_completion_tokens": statistics.median(tokens) if tokens else None,
        "runs": n,
        "errors": len(scored) - len(ok),
        "details": [_detail(r) for r in scored],
    }
    if facts:
        cell["facts"] = facts
    return cell


def rescore(results: dict) -> dict:
    """Recompute every cell's scores from its stored details, with no model call. Keeps
    each cell's skills_ref, tools_sha, runs, answers and tool results; replaces the scores
    and the per-run unsupported_* / attribution_lines. Returns a new dict."""
    out = copy.deepcopy(results)
    for key, cell in out.get("cells", {}).items():
        if not cell.get("details"):
            continue
        _, stem, _ = _split_key(key)
        scenario = load_scenario(SCENARIOS_DIR / f"{stem}.yaml")
        body = cell.get("skill_body")
        if body is None:  # a cell stored before skill_body existed: read by its ref
            ref = cell.get("skills_ref", "worktree")
            body = load_skill_body(scenario["skill"], None if ref == "worktree" else ref)
        scored = []
        for d in cell["details"]:
            run = AgentRun(
                trajectory=list(d["trajectory"]), final_answer=d["answer"],
                steps=len(d["trajectory"]), error=d["error"],
                tool_results=[ToolResult(r["name"], r["args"], r["result"])
                              for r in d["tool_results"]],
                seconds=d["seconds"], completion_tokens=d["completion_tokens"])
            scored.append(score_run(scenario, run, body))
        cell.update(summarise(scored))
    return out


# --- rendering -----------------------------------------------------------------------

def _pct(x: float | None) -> str:
    return _DASH if x is None else f"{x:.0%}"


def _row_values(cell: dict | None) -> list[str]:
    """The seven values for one cell: coverage, goal, grounded, attribution, median s,
    median completion tokens, errors/runs. A missing value is a dash; in an all-error
    cell the six measures are `err`."""
    if cell is None:
        return [_DASH] * 7
    errors = f"{cell.get('errors', 0)}/{cell.get('runs', 0)}"
    if cell.get("runs") and cell.get("errors", 0) >= cell["runs"]:
        return ["err"] * 6 + [errors]
    att = cell.get("attribution")
    attribution = (_DASH if not att else
                   f"{att['right']:.0%}/{att['declined']:.0%}/{att['wrong']:.0%}")
    sec = cell.get("median_seconds")
    tok = cell.get("median_completion_tokens")
    return [_pct(cell.get("coverage")), _pct(cell.get("goal_rate")),
            _pct(cell.get("grounded_rate")), attribution,
            _DASH if sec is None else f"{sec:.1f}",
            _DASH if tok is None else f"{tok:.0f}", errors]


def _fact_keys(cells: dict, scn: str) -> list[str]:
    """The fact keys any cell of this scenario reports, in first-seen order."""
    keys: list[str] = []
    for key, cell in cells.items():
        if cell and _split_key(key)[1] == scn:
            keys += [k for k in cell.get("facts") or {} if k not in keys]
    return keys


def _fact_values(cell: dict | None, keys: list[str]) -> list[str]:
    """`right/declined/wrong` run counts per fact key; a dash where there are none."""
    facts = (cell or {}).get("facts") or {}
    return [_DASH if k not in facts
            else f"{facts[k]['right']}/{facts[k]['declined']}/{facts[k]['wrong']}"
            for k in keys]


def render_agentic_md(results: dict) -> str:
    cells = results.get("cells", {})
    keys = [_split_key(k) for k in cells]
    # A cell written before temperature was stored ran at 0.
    temperatures: list[str] = []
    for c in cells.values():
        label = _temperature_label(c.get("temperature", 0) if c else 0)
        if label not in temperatures:
            temperatures.append(label)
    scenarios = sorted({scn for _, scn, _ in keys})
    models = list(results.get("models", []))
    known = {m["tag"] for m in models}
    for tag, _, _ in keys:
        if tag not in known:
            models.append({"tag": tag, "display": tag})
            known.add(tag)

    lines = [
        "# Multi-step (agentic) skill scorecard",
        "",
        "The July 2026 table (older models, pre-grounding scoring) is kept in "
        "[AGENTIC-2026-07.md](AGENTIC-2026-07.md).",
        "",
        f"Endpoint `{results.get('base_url', '')}` · generated {results.get('date', '')}"
        + (f" · temperature: {', '.join(temperatures)}" if temperatures else ""),
        "",
        "One table per scenario, one row per model and arm (an arm is the skill text the run "
        "used). Columns: **coverage** and **goal** over all runs; **grounded** (the answer "
        "has no host-like name, id, date, time or number that is absent from its inputs) "
        "and **attribution** (`right/declined/wrong`) "
        "over runs that did not error; **median s** and **median completion tokens** per "
        "run; **errors** is errored runs / runs. `err` = every run errored; "
        "`–` = not run or not available.",
    ]
    for scn in scenarios:
        arms = sorted({a for _, s, a in keys if s == scn},
                      key=lambda a: (a != DEFAULT_ARM, a))
        fact_keys = _fact_keys(cells, scn)
        fact_head = "".join(f" {k} (r/d/w) |" for k in fact_keys)
        lines += ["", f"## {scn}", "",
                  "| Model | Arm | Coverage | Goal | Grounded | Attribution |" + fact_head
                  + " Median s | Median tokens | Errors |",
                  "|---|---|---|---|---|---|" + "---|" * len(fact_keys) + "---|---|---|"]
        for m in models:
            for arm in arms:
                cell = cells.get(cell_key(m["tag"], scn, arm))
                vals = _row_values(cell)
                vals[4:4] = _fact_values(cell, fact_keys)
                lines.append("| " + " | ".join([m["display"], arm, *vals]) + " |")
    lines.extend(_perf_lines(results, models))
    return "\n".join(lines) + "\n"


def _perf_lines(results: dict, models: list[dict]) -> list[str]:
    """A companion 'Speed & footprint' table: median wall-clock to drive one scenario,
    and resident VRAM. Rows show '–' where a metric wasn't captured."""
    perf = results.get("perf", {})
    lat: dict[str, list[float]] = {}
    for k, c in results.get("cells", {}).items():
        sec = c.get("median_seconds", c.get("latency_s")) if c else None
        if sec is not None:
            lat.setdefault(_split_key(k)[0], []).append(sec)
    lines = [
        "",
        "## Speed & footprint",
        "",
        "Median wall-clock to drive **one scenario** end-to-end (multi-step loop against "
        "mock tools), across that model's cells, and resident **VRAM** where the endpoint "
        "reports it (Ollama `size_vram`).",
        "",
        "| Model | median s / scenario | VRAM |",
        "|---|---|---|",
    ]
    for m in models:
        tag = m["tag"]
        med = statistics.median(lat[tag]) if lat.get(tag) else None
        vram = perf.get(tag, {}).get("vram_gb")
        lines.append(f"| {m['display']} | {f'{med:.1f}s' if med is not None else _DASH} "
                     f"| {f'{vram:.1f} GB' if vram is not None else _DASH} |")
    return lines


def write_agentic_md(results: dict, path: Path | None = None) -> None:
    path = path or AGENTIC_MD
    table = render_agentic_md(results)
    existing = path.read_text() if path.exists() else ""
    if _FINDINGS_MARKER in existing:
        tail = _FINDINGS_MARKER + existing.split(_FINDINGS_MARKER, 1)[1]
    else:
        tail = _FINDINGS_MARKER + "\n"
    _atomic_write_text(path, table + "\n" + tail)


# --- command line --------------------------------------------------------------------

def _selected_scenarios(pattern: str) -> list[tuple[str, dict]]:
    return [(p.stem, load_scenario(p)) for p in sorted(SCENARIOS_DIR.glob(f"{pattern}.yaml"))]


def _select(args: argparse.Namespace) -> tuple[list[dict], list[dict], list[tuple[str, dict]]]:
    """The models file, the chosen models and the chosen scenarios; exits with a clear
    message (before any model call) when the selection matches nothing."""
    file_models = load_models(Path(args.models_file))
    models = file_models
    if args.models:
        wanted = [t.strip() for t in args.models.split(",") if t.strip()]
        valid = [m["tag"] for m in file_models]
        unknown = [t for t in wanted if t not in valid]
        if unknown:
            raise SystemExit(f"unknown model tag(s) {', '.join(unknown)} for "
                             f"{args.models_file}; valid tags: {', '.join(valid)}")
        models = [m for m in file_models if m["tag"] in wanted]
    scenarios = _selected_scenarios(args.scenarios)
    if not scenarios:
        stems = sorted(p.stem for p in SCENARIOS_DIR.glob("*.yaml"))
        raise SystemExit(f"--scenarios {args.scenarios!r} matches no scenario; "
                         f"valid stems: {', '.join(stems)}")
    return file_models, models, scenarios


async def _amain(args: argparse.Namespace) -> None:
    file_models, models, scenarios = _select(args)
    ref_sha = resolve_ref(args.skills_ref) if args.skills_ref else None
    stored_ref = ref_sha or "worktree"
    sha = tools_sha()

    results_path = RESULTS_DIR / f"agentic-{args.date}.json"
    results = load_results(results_path)
    results.update({"base_url": args.base_url, "date": args.date})
    cells = results.setdefault("cells", {})
    perf = results.setdefault("perf", {})
    for m in models:
        async with ModelClient(
            args.base_url, m["tag"], timeout=args.timeout, max_tokens=args.max_tokens,
            temperature=None if args.temperature == "server" else args.temperature,
            **({"reasoning_effort": m["reasoning_effort"]} if "reasoning_effort" in m else {}),
        ) as client:
            for name, scenario in scenarios:
                key = cell_key(m["tag"], name, args.arm)
                if key in cells and not args.force:
                    if cells[key].get("skills_ref") != stored_ref:
                        print(f"warning: {key} already exists with skills_ref "
                              f"{cells[key].get('skills_ref')}, this command uses {stored_ref}; "
                              "skipped (use --force to re-run)", file=sys.stderr)
                    if cells[key].get("temperature", 0) != args.temperature:
                        print(f"warning: {key} already exists with temperature "
                              f"{cells[key].get('temperature', 0)}, this command uses "
                              f"{args.temperature}; skipped (use --force to re-run)",
                              file=sys.stderr)
                    continue
                skill_body = load_skill_body(scenario["skill"], ref_sha)
                scored = [await run_scenario(client, scenario, skills_ref=ref_sha)
                          for _ in range(args.runs)]
                cells[key] = {**summarise(scored), "skills_ref": stored_ref, "tools_sha": sha,
                              "skill_body": skill_body, "temperature": args.temperature}
                merge_models(results, file_models)
                save_results(results, results_path)
                write_agentic_md(results)
                print(f"scored {m['tag']} {name} [{args.arm}]")
            # while the model is still resident, capture its VRAM footprint
            vram = await _query_vram_gb(args.base_url, m["tag"])
            if vram is not None:
                perf[m["tag"]] = {"vram_gb": vram}
        merge_models(results, file_models)
        save_results(results, results_path)
        write_agentic_md(results)
    print(f"Wrote {AGENTIC_MD}")


def _rescore_main(args: argparse.Namespace) -> None:
    results_path = RESULTS_DIR / f"agentic-{args.date}.json"
    if not results_path.exists():
        raise SystemExit(f"no results file to re-score: {results_path}")
    results = rescore(load_results(results_path))
    save_results(results, results_path)
    write_agentic_md(results)
    print(f"Re-scored {results_path.name}; wrote {AGENTIC_MD}")


def _positive_int(text: str) -> int:
    n = int(text)
    if n < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return n


def main() -> None:
    p = argparse.ArgumentParser(
        description="f0_sectools agentic skill scorecard (skill x model x arm)"
    )
    p.add_argument("--base-url", default="http://localhost:11434/v1")
    p.add_argument("--runs", type=_positive_int, default=1)
    p.add_argument(
        "--models",
        default=None,
        help="comma-separated tags; default all in the models file",
    )
    p.add_argument("--models-file", default=str(EVALS / "models.yaml"),
                   help="which model matrix to load")
    p.add_argument("--scenarios", default="*", help="glob on the scenario stem")
    p.add_argument("--arm", default=DEFAULT_ARM, help="label stored with the cell")
    p.add_argument("--skills-ref", default=None,
                   help="git ref to read skill text from; default the working tree")
    p.add_argument("--timeout", type=float, default=180.0, help="seconds per model call")
    p.add_argument("--max-tokens", type=int, default=None, help="answer limit per call")
    p.add_argument("--temperature", type=parse_temperature, default="server",
                   help="'server' (default: leave it out, so the serving side's sampler "
                        "settings apply) or a number >= 0")
    p.add_argument("--rescore", action="store_true",
                   help="recompute scores from stored details; makes no model call")
    p.add_argument("--date", default=None, help="date stamp; default today (UTC)")
    p.add_argument("--force", action="store_true", help="re-run cells already present")
    args = p.parse_args()
    if not args.date:
        args.date = datetime.now(UTC).date().isoformat()
    if args.rescore:
        _rescore_main(args)
    else:
        asyncio.run(_amain(args))


if __name__ == "__main__":
    main()
