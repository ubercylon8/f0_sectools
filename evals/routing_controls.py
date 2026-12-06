"""Routing controls for the combined tool list: redo the task-by-task routing counts
and the "neutral extra tool" controls that the lean-skills pilot reports.

Two commands (run from the repository root):

    uv run python -m evals.routing_controls run --model M --out FILE \\
        [--base-url URL] [--runs 3] [--without TOOL ...] [--placebo NAME --at TOOL ...]
    uv run python -m evals.routing_controls compare BASE.json OTHER.json [...]

`run` makes one pass over the combined suite (the repo's own combined tool list and
tasks, the same client and scorer as `evals.run`, temperature 0) and writes one record
per task to FILE after every task. `--without TOOL` takes that tool out of the list;
`--placebo NAME --at TOOL` puts a neutral tool NAME in TOOL's position. Both drop the
tasks that expect TOOL, and both may be repeated (each --placebo pairs with the --at
given at the same position). `compare` lines up each OTHER file against BASE on the tasks
BASE holds. A call that fails after retries counts as a failed run and increments the
record's `errors`.
"""
from __future__ import annotations

import argparse
import asyncio
import collections
import copy
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from evals.run import ModelClient, combined_tasks, combined_tool_schemas, score_task

DEFAULT_BASE_URL = "http://127.0.0.1:8080/v1"

# Neutral tools no task targets: name -> (argument, argument title, description).
# Each takes one string argument and says what it is not for, so it competes with
# nothing but the size of the list.
PLACEBOS: dict[str, tuple[str, str, str]] = {
    "get_license_usage": (
        "sku_id", "Sku Id",
        "One Microsoft 365 licence by its SKU id, with the seats assigned to it and the "
        "seats still free. Use when asked how many licences of one product are in use or "
        "left. Returns one finding for the licence and one per assigned group. Not for "
        "devices, users or security data: use the device, identity and security tools for "
        "those."),
    "get_backup_job": (
        "job_id", "Job Id",
        "One backup job by its job id, with the size and duration of its last run "
        "and the restore points it holds. Use when asked whether one named backup "
        "finished or how long it took. Returns one finding for the job and one per "
        "restore point. Not for alerts, devices or users: use the security, device "
        "and identity tools for those. Read-only."),
    "get_network_share": (
        "share_name", "Share Name",
        "One file server share by its share name, with the space used and free on it and "
        "the number of open sessions. Use when asked whether one named share is nearly "
        "full or who is connected to it. Returns one finding for the share and one per "
        "open session. Not for alerts, endpoints or accounts: use the security, device "
        "and identity tools for those. Read-only."),
    "get_print_queue": (
        "queue_name", "Queue Name",
        "One office printer by its queue name, with the jobs waiting on it and the "
        "toner and paper state it last reported. Use when asked why one named "
        "printer is not printing. Returns one finding for the printer and one per "
        "waiting job. Not for endpoints, alerts or accounts: use the device, "
        "security and identity tools for those. Read-only."),
}


def _index_of(tools: list[dict], name: str) -> int:
    for i, t in enumerate(tools):
        if t["function"]["name"] == name:
            return i
    raise ValueError(f"tool {name!r} is not in the tool list")


def remove_tool(tools: list[dict], name: str) -> list[dict]:
    """The list without tool `name`; ValueError when it is not there."""
    idx = _index_of(tools, name)
    return [*tools[:idx], *tools[idx + 1:]]


def remove_tools(tools: list[dict], names: list[str]) -> list[dict]:
    """The list without each tool in `names`; ValueError when one is not there."""
    out = tools
    for name in names:
        out = remove_tool(out, name)
    return out


def placebo_schema(name: str, template: dict) -> dict:
    """A copy of `template` renamed to the neutral tool `name`, with that tool's
    description and its one string argument."""
    if name not in PLACEBOS:
        raise ValueError(f"unknown placebo {name!r}; choose from {sorted(PLACEBOS)}")
    arg, title, desc = PLACEBOS[name]
    schema = copy.deepcopy(template)
    fn = schema["function"]
    fn["name"] = name
    fn["description"] = desc
    params = fn.setdefault("parameters", {"type": "object"})
    params["properties"] = {arg: {"title": title, "type": "string"}}
    params["required"] = [arg]
    params["title"] = f"{name}Arguments"
    return schema


def replace_with_placebo(tools: list[dict], at: str, name: str) -> list[dict]:
    """The list with tool `at` replaced, in the same position, by neutral tool `name`."""
    if name not in PLACEBOS:
        raise ValueError(f"unknown placebo {name!r}; choose from {sorted(PLACEBOS)}")
    idx = _index_of(tools, at)
    out = list(tools)
    out[idx] = placebo_schema(name, tools[idx])
    return out


def replace_with_placebos(tools: list[dict], pairs: list[tuple[str, str]]) -> list[dict]:
    """The list with each `at` tool of (at, name) replaced, in its own position in
    `tools`, by neutral tool `name`. Every position is read from the original list, so
    the length and every other tool are untouched."""
    out = list(tools)
    for at, name in pairs:
        if name not in PLACEBOS:
            raise ValueError(f"unknown placebo {name!r}; choose from {sorted(PLACEBOS)}")
        idx = _index_of(tools, at)
        out[idx] = placebo_schema(name, tools[idx])
    return out


def drop_tasks(tasks: list[dict], tool: str) -> list[dict]:
    """The tasks that do not expect `tool`."""
    return [t for t in tasks if t["expect_tool"] != tool]


async def run_records(tools: list[dict], tasks: list[dict], client: Any, runs: int,
                      out: Path, meta: dict[str, Any]) -> list[dict]:
    """One record per task, written to `out` after every task. A call that raises
    RuntimeError (failed after retries) is a failed run and adds to `errors`."""
    rows: list[dict] = []
    for task in tasks:
        calls: list[str | None] = []
        tool_ok = errors = 0
        for _ in range(runs):
            try:
                call = await client.call(task["prompt"], tools)
            except RuntimeError as e:
                print(f"call failed: {str(e)[:120]}", file=sys.stderr)
                call, errors = None, errors + 1
            s = score_task(task, call)
            calls.append(s["called"])
            tool_ok += 1 if s["tool_correct"] else 0
        rows.append({"prompt": task["prompt"], "expect_tool": task["expect_tool"],
                     "origin": task.get("origin") or task.get("server"),
                     "tool_ok": tool_ok, "runs": runs, "calls": calls, "errors": errors})
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(
            {**meta, "tool_count": len(tools), "tasks": rows,
             "written": time.strftime("%H:%M:%S")}, indent=1))
    return rows


def compare_runs(base: dict[str, dict], other: dict[str, dict]) -> dict[str, Any]:
    """`other` against `base`, both {prompt: record}, on the tasks `base` holds.
    `incomplete` is True when `other` lacks one of them (no totals then)."""
    present = sum(k in other for k in base)
    if present < len(base):
        return {"incomplete": True, "present": present, "of": len(base)}
    before: collections.Counter[str] = collections.Counter()
    after: collections.Counter[str] = collections.Counter()
    for k, rec in base.items():
        before[rec["expect_tool"]] += rec["tool_ok"]
        after[rec["expect_tool"]] += other[k]["tool_ok"]
    return {
        "incomplete": False,
        "correct": sum(other[k]["tool_ok"] for k in base),
        "possible": sum(rec["runs"] for rec in base.values()),
        "changed": sum(other[k]["tool_ok"] != base[k]["tool_ok"] for k in base),
        "losers": [f"{t} {before[t]}→{after[t]}" for t in sorted(before)
                   if before[t] - after[t] > 1],
        "errors": sum(r.get("errors", 0) for r in other.values()),
        "per_tool": dict(after),
    }


def format_comparison(base_name: str, base: dict[str, dict],
                      others: list[tuple[str, dict[str, dict]]]) -> str:
    possible = sum(rec["runs"] for rec in base.values())
    lines = [f"{'condition':20} correct/{possible}  tasks changed  tools losing >1 run"]
    results = [(base_name, compare_runs(base, base)),
               *((n, compare_runs(base, d)) for n, d in others)]
    per_tool: dict[str, dict[str, int]] = {}
    for name, r in results:
        if r["incomplete"]:
            lines.append(f"{name:20} INCOMPLETE ({r['present']} of {r['of']} tasks)")
            continue
        per_tool[name] = r["per_tool"]
        errs = f"   errors {r['errors']}" if r["errors"] else ""
        lines.append(f"{name:20} {r['correct']:4}         {r['changed']:3}            "
                     f"{', '.join(r['losers']) or '-'}{errs}")
    names = list(per_tool)
    if names:
        lines += ["", f"per tool, any condition differs from {base_name}:",
                  f"  {'tool':26}" + "".join(f"{n[:14]:>16}" for n in names)]
        for t in sorted(per_tool[names[0]]):
            vals = [per_tool[n].get(t, 0) for n in names]
            if len(set(vals)) > 1:
                lines.append(f"  {t:26}" + "".join(f"{v:>16}" for v in vals))
    return "\n".join(lines)


def _load(path: str) -> dict[str, dict]:
    return {t["prompt"]: t for t in json.loads(Path(path).read_text())["tasks"]}


def check_controls(without: list[str], placebo: list[str], at: list[str]) -> str | None:
    """The reason these --without/--placebo/--at lists cannot be used, or None."""
    if len(placebo) != len(at):
        return (f"{len(placebo)} --placebo but {len(at)} --at; "
                "give one --at for each --placebo")
    if placebo and without:
        return "use --without or --placebo, not both"
    if len(set(placebo)) != len(placebo):
        return "the same --placebo twice; each neutral tool can stand in only once"
    if len(set(at)) != len(at):
        return "the same --at twice; one position takes one neutral tool"
    if len(set(without)) != len(without):
        return "the same --without twice"
    return None


def build_condition(tools: list[dict], tasks: list[dict], without: list[str],
                    placebo: list[str], at: list[str]) -> tuple[list[dict], list[dict], dict]:
    """The tool list and tasks for one condition, plus what to record about it."""
    meta: dict[str, Any] = {}
    removed = without or at
    if without:
        tools = remove_tools(tools, without)
        meta["without"] = list(without)
    elif placebo:
        tools = replace_with_placebos(tools, list(zip(at, placebo, strict=True)))
        meta.update({"placebo": list(placebo), "at": list(at)})
    for name in removed:
        tasks = drop_tasks(tasks, name)
    return tools, tasks, meta


async def _run(args: argparse.Namespace) -> None:
    tools, tasks, cond = build_condition(await combined_tool_schemas(), combined_tasks(),
                                         args.without, args.placebo, args.at)
    meta: dict[str, Any] = {"model": args.model, **cond}
    print(f"{len(tasks)} tasks, {len(tools)} tools", file=sys.stderr)
    async with ModelClient(args.base_url, args.model,
                           os.environ.get("OPENAI_API_KEY")) as client:
        rows = await run_records(tools, tasks, client, args.runs, Path(args.out), meta)
    print(f"done: {len(rows)} tasks, {len(tools)} tools -> {args.out}")


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="one pass of the combined suite, one record per task")
    r.add_argument("--model", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--base-url", default=DEFAULT_BASE_URL)
    r.add_argument("--runs", type=int, default=3)
    r.add_argument("--without", action="append", default=[], metavar="TOOL",
                   help="remove this tool; repeat to remove several")
    r.add_argument("--placebo", action="append", default=[], choices=sorted(PLACEBOS),
                   help="a neutral tool; repeat, each paired with the --at at the same position")
    r.add_argument("--at", action="append", default=[], metavar="TOOL",
                   help="the tool whose position the paired --placebo takes")
    c = sub.add_parser("compare", help="other record files against the first")
    c.add_argument("files", nargs="+", metavar="FILE")
    args = p.parse_args(argv)
    if args.command == "run":
        problem = check_controls(args.without, args.placebo, args.at)
        if problem:
            p.error(problem)
        asyncio.run(_run(args))
        return
    if len(args.files) < 2:
        raise SystemExit("compare needs BASE.json and at least one OTHER.json")
    base = _load(args.files[0])
    others = [(Path(f).stem, _load(f)) for f in args.files[1:]]
    print(format_comparison(Path(args.files[0]).stem, base, others))


if __name__ == "__main__":
    main()
