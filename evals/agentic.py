"""Multi-step (agentic) skill eval: can a small local model DRIVE a whole SKILL.md
procedure? Skill-adherence — the skill's Procedure is injected live — scored on a
dual metric: tool-coverage% (order-tolerant) + goal-reached (keyword check).

Deterministic per-scenario mock tools; local-only (needs Ollama), never CI. The
harness logic here is covered by evals/tests/test_agentic.py (offline, fake model).
"""
from __future__ import annotations

import re
import subprocess
from collections.abc import Callable
from pathlib import Path

import yaml

from .run import AgentRun, ModelClient, combined_tool_schemas

EVALS = Path(__file__).resolve().parent
SKILLS_DIR = EVALS.parent / "skills"
SCENARIOS_DIR = EVALS / "scenarios"

IDENTITY = (
    "You are a security-operations assistant with read-only tools over the "
    "operator's own security platforms. Report only what the tools return: no tool "
    "result, no claim. If a tool reports a missing permission or a rate limit, say "
    "so instead of retrying. When you have enough to answer, reply with the final "
    "answer and no further tool call."
)

REPO_ROOT = EVALS.parent


class SkillNotFound(Exception):
    """The skill's SKILL.md is absent (at the given ref) or has an empty body."""


def _strip_frontmatter(text: str) -> str:
    m = re.match(r"\A---\s*\n.*?\n---[ \t]*(?:\n|\Z)", text, re.DOTALL)
    return (text[m.end():] if m else text).strip()


def load_skill_body(skill: str, ref: str | None = None) -> str:
    """Return the whole SKILL.md body (everything after the frontmatter), from the
    working tree, or from `git show <ref>:skills/<skill>/SKILL.md` when `ref` is set."""
    if ref is None:
        path = SKILLS_DIR / skill / "SKILL.md"
        if not path.is_file():
            raise SkillNotFound(f"{skill}: no SKILL.md in the working tree")
        text = path.read_text()
    else:
        proc = subprocess.run(  # noqa: S603 - argument list, no shell
            ["git", "show", f"{ref}:skills/{skill}/SKILL.md"],  # noqa: S607
            cwd=REPO_ROOT, capture_output=True, text=True,
        )
        if proc.returncode != 0:
            raise SkillNotFound(f"{skill}: not found at ref {ref}")
        text = proc.stdout
    body = _strip_frontmatter(text)
    if not body:
        raise SkillNotFound(f"{skill}: empty body")
    return body


def resolve_ref(ref: str | None) -> str:
    """Return the 40-char commit sha for `ref`, or "worktree" when `ref` is None."""
    if ref is None:
        return "worktree"
    proc = subprocess.run(  # noqa: S603 - argument list, no shell
        ["git", "rev-parse", "--verify", f"{ref}^{{commit}}"],  # noqa: S607
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise ValueError(f"cannot resolve git ref {ref!r}")
    return proc.stdout.strip()


def build_system_prompt(skill: str, ref: str | None = None) -> str:
    return f"{IDENTITY}\n\n{load_skill_body(skill, ref)}"


def make_mock_fn(scenario: dict) -> Callable[[str, dict], list]:
    mocks = scenario.get("mocks", {})

    def mock_fn(name: str, args: dict) -> list:
        if name not in mocks:
            return [{"note": f"no mock for {name}"}]
        entry = mocks[name]
        if isinstance(entry, dict):
            cases = {str(k).lower(): v for k, v in entry.get("cases", {}).items()}
            value = args.get(entry["by"])
            if value is not None and str(value).lower() in cases:
                return cases[str(value).lower()]
            return entry.get("default", [])
        return entry

    return mock_fn


def _synonyms(concept: str | list) -> list[str]:
    """A goal 'concept' is either a single keyword (str) or a list of synonyms.
    Normalize to a list of acceptable surface forms."""
    return concept if isinstance(concept, list) else [concept]


def _goal_reached(goal_keywords: list, answer_lower: str) -> bool:
    """Goal is reached when EVERY concept is captured — a concept is captured if ANY
    of its synonyms appears. Concept groups (e.g. ['risky','high-risk','flagged'])
    fix phrasing brittleness while still requiring each distinct concept to appear."""
    return all(
        any(syn.lower() in answer_lower for syn in _synonyms(concept))
        for concept in goal_keywords
    )


def score_run(scenario: dict, run: AgentRun) -> dict:
    required = scenario.get("required_tools", [])
    called = set(run.trajectory)
    coverage = (sum(1 for t in required if t in called) / len(required)) if required else 1.0
    answer = (run.final_answer or "").lower()
    goal = _goal_reached(scenario.get("goal_keywords", []), answer)
    goal_reached = bool(goal) and run.error is None
    return {
        "coverage": coverage,
        "goal_reached": goal_reached,
        "passed": coverage == 1.0 and goal_reached,
        "trajectory": run.trajectory,
        "error": run.error,
    }


def load_scenario(path: Path) -> dict:
    """Load a scenario file. `extends: <stem>` loads <stem>.yaml from the same
    directory first; the child's keys replace the parent's, except `mocks`, which are
    merged per tool name. One level only."""
    scenario = yaml.safe_load(path.read_text())
    parent_stem = scenario.pop("extends", None)
    if parent_stem is None:
        return scenario
    parent = yaml.safe_load((path.parent / f"{parent_stem}.yaml").read_text())
    if "extends" in parent:
        raise ValueError(f"{path.name}: parent {parent_stem!r} itself has extends")
    merged = {**parent, **scenario}
    merged["mocks"] = {**parent.get("mocks", {}), **scenario.get("mocks", {})}
    return merged


async def run_scenario(client: ModelClient, scenario: dict) -> dict:
    """Run one scenario end-to-end and score it."""
    system = build_system_prompt(scenario["skill"])
    tools = await combined_tool_schemas()
    run = await client.run_agent(system, scenario["task"], tools, make_mock_fn(scenario))
    return score_run(scenario, run)
