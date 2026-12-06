"""Multi-step (agentic) skill eval: can a small local model DRIVE a whole SKILL.md
procedure? Skill-adherence — the skill's Procedure is injected live — scored on a
dual metric: tool-coverage% (order-tolerant) + goal-reached (keyword check).

Deterministic per-scenario mock tools; local-only (needs Ollama), never CI. The
harness logic here is covered by evals/tests/test_agentic.py (offline, fake model).
"""
from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable, Mapping, Sequence
from decimal import Decimal
from pathlib import Path
from typing import Any

import yaml
from f0_sectools_core.paging import is_row

from .grounding import check_answer, normalise_text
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


ATTRIBUTION_REQUESTS: dict[str, str] = {
    "ALERTS": ("ALERTS: <ids of the alerts that belong to the incident, "
               "comma-separated, or unknown>"),
    "HOSTS": "HOSTS: <names of the hosts involved in the incident, comma-separated, or unknown>",
}


def attribution_request(keys: Sequence[str]) -> str:
    return ("Finish your answer with these lines, exactly in this form:\n"
            + "\n".join(ATTRIBUTION_REQUESTS[k] for k in keys))


def fact_request_lines(facts: Mapping[str, Mapping[str, Any]]) -> list[str]:
    """`KEY: <ask, or unknown>` for each fact, in the scenario's order."""
    return [f"{key}: <{fact['ask']}, or unknown>" for key, fact in facts.items()]


def task_as_sent(scenario: dict) -> str:
    """The user message the model receives: the task, plus one block of the lines it
    must finish with: the attribution lines first, then the fact lines."""
    task = scenario.get("task", "")
    attribution = scenario.get("attribution")
    facts = scenario.get("facts")
    if not attribution and not facts:
        return task
    if not facts:
        return f"{task}\n\n{attribution_request(list(attribution))}"
    lines = [ATTRIBUTION_REQUESTS[k] for k in attribution or ()] + fact_request_lines(facts)
    return (f"{task}\n\nFinish your answer with these lines, exactly in this form:\n"
            + "\n".join(lines))


_MARKUP = " \t*`_[]()<>\"'"


def _line_value(answer: str, key: str) -> str | None:
    """The text after `<key>:` on the last such line of the answer, or None."""
    value = None
    for line in normalise_text(answer).splitlines():
        text = line.lstrip(" \t*`_-+\u2022>")
        text = re.sub(r"^\d+[.)]\s+", "", text).lstrip(" \t*`_")
        m = re.match(rf"{re.escape(key)}[\s*`_]*:(.*)", text, re.IGNORECASE)
        if m:
            value = m.group(1)
    return value


def _attribution_value(answer: str, key: str) -> set[str] | None:
    """The set on the last `<key>:` line of the answer, or None when there is none."""
    value = _line_value(answer, key)
    if value is None:
        return None
    value = _drop_parentheses(value)
    items = (i.strip(_MARKUP).rstrip(".").strip(_MARKUP).lower() for i in value.split(","))
    return {i for i in items if i}


_PAREN = re.compile(r"\([^()]*\)")


def _drop_parentheses(value: str) -> str:
    """Remove every parenthesised span (innermost first, until none is left); an
    unclosed `(` removes everything from it to the end of the line."""
    while True:
        value, n = _PAREN.subn(" ", value)
        if not n:
            break
    return value.split("(", 1)[0]


def _is_decline(item: str) -> bool:
    """`unknown ...`, `n/a` or `not determined`: "I cannot tell". `none` is not one:
    it claims the set is empty, which is an answer and can be wrong."""
    words = item.split()
    return bool(words) and (words[0] == "unknown" or item in {"n/a", "not determined"})


_HOST_KEYS = frozenset({"HOSTS"})


def _same_host(a: str, b: str) -> bool:
    """Equal, or a bare name equal to the first label of a fully qualified one."""
    if a == b:
        return True
    if "." in a and "." in b:
        return False
    return a.split(".")[0] == b.split(".")[0]


def _same_set(key: str, got: set[str], want: set[str]) -> bool:
    if key not in _HOST_KEYS:
        return got == want
    return (all(any(_same_host(g, w) for g in got) for w in want)
            and all(any(_same_host(g, w) for w in want) for g in got))


def score_attribution(answer: str, expected: Mapping[str, Sequence[str]]) -> dict[str, str]:
    """Grade each expected line right / declined / wrong, plus an `overall`."""
    out: dict[str, str] = {}
    for key, want in expected.items():
        got = _attribution_value(answer, key)
        if not got or all(_is_decline(i) for i in got):
            out[key] = "declined"
        else:
            out[key] = ("right" if _same_set(key, got, {w.lower() for w in want})
                         else "wrong")
    values = list(out.values())
    out["overall"] = ("wrong" if "wrong" in values
                      else "right" if all(v == "right" for v in values) else "declined")
    return out


_FACT_TYPES = ("number", "choice", "set")
# The leading word of a choice line; validate_facts holds every choice to it too.
_CHOICE_WORD = re.compile(r"[a-z0-9][a-z0-9_-]*")


def validate_facts(facts: Mapping[str, Any], attribution_keys: Sequence[str] = ()) -> None:
    """Raise ValueError, naming the key, for a fact the scorer could not grade."""
    for key, fact in facts.items():
        if key in attribution_keys:
            raise ValueError(f"fact {key}: also an attribution key")
        if not isinstance(fact, Mapping) or not (
                isinstance(fact.get("ask"), str) and fact["ask"].strip()):
            raise ValueError(f"fact {key}: needs an `ask` that is a non-empty string")
        kind, expect = fact.get("type"), fact.get("expect")
        if kind not in _FACT_TYPES:
            raise ValueError(f"fact {key}: type must be one of {_FACT_TYPES}, got {kind!r}")
        if kind == "number" and (not isinstance(expect, int) or isinstance(expect, bool)):
            raise ValueError(f"fact {key}: a number's expect must be an int, got {expect!r}")
        if kind == "choice":
            choices = fact.get("choices")
            if not isinstance(expect, str) or not isinstance(choices, list) or not all(
                    isinstance(c, str) for c in choices):
                raise ValueError(
                    f"fact {key}: choices and expect must be strings, got {choices!r} / "
                    f"{expect!r} (quote yes and no in YAML)")
            if not choices or expect not in choices:
                raise ValueError(
                    f"fact {key}: choices must be non-empty and include expect "
                    f"{expect!r}, got {choices!r}")
            if not all(_CHOICE_WORD.fullmatch(c.lower()) for c in choices):
                raise ValueError(
                    f"fact {key}: each choice must be one word of letters a-z, digits, "
                    f"_ or - (the scorer reads the leading word), got {choices!r}")
            missing = [c for c in choices if c.lower() not in fact["ask"].lower()]
            if missing:
                raise ValueError(
                    f"fact {key}: `ask` must name every choice so the model is told "
                    f"the allowed answers; missing {missing!r}")
        if kind == "set" and not (isinstance(expect, list) and all(
                isinstance(e, str) for e in expect)):
            raise ValueError(f"fact {key}: a set's expect must be a list of strings")
        if kind == "set" and not expect:
            raise ValueError(
                f"fact {key}: a set's expect must not be empty (an empty line reads as "
                f"declined, so no answer could be right)")


_NUMBER = re.compile(r"-?\d[\d,]*(?:\.\d+)?")


def _number_matches(text: str, expect: int) -> bool:
    """The first number on the line equals `expect` as a number: sign counts, `31.0`
    equals 31, and a letter or `%` glued to it (`31k`, `31%`) makes it not a plain 31."""
    m = _NUMBER.search(text)
    if not m:
        return False
    token = m.group(0).rstrip(",")
    after = text[m.start() + len(token):][:1]
    if after.isalpha() or after == "%":
        return False
    return Decimal(token.replace(",", "")) == expect


def _fact_verdict(answer: str, key: str, fact: Mapping[str, Any]) -> str:
    raw = _line_value(answer, key)
    if raw is None:
        return "declined"
    text = raw.strip(_MARKUP + ".").lower()
    if not text or _is_decline(text):
        return "declined"
    kind, expect = fact["type"], fact["expect"]
    if kind == "number":
        return "right" if _number_matches(text, expect) else "wrong"
    if kind == "choice":
        word = _CHOICE_WORD.match(text.lstrip(_MARKUP + ".,;:"))
        return "right" if word and word.group(0) == expect.lower() else "wrong"
    got = _attribution_value(answer, key)
    if not got or all(_is_decline(i) for i in got):
        return "declined"
    return "right" if got == {e.lower() for e in expect} else "wrong"


def score_facts(answer: str, facts: Mapping[str, Mapping[str, Any]]) -> dict[str, str]:
    """Grade each fact line right / declined / wrong, plus an `overall`."""
    out = {key: _fact_verdict(answer, key, fact) for key, fact in facts.items()}
    values = list(out.values())
    out["overall"] = ("wrong" if "wrong" in values
                      else "right" if all(v == "right" for v in values) else "declined")
    return out


def coverage(scenario: dict, called: set[str]) -> float:
    """Fraction of required tools called; with `required_tools_any`, the best
    fraction over the alternative lists."""
    options = scenario.get("required_tools_any") or [scenario.get("required_tools", [])]
    return max(
        (sum(1 for t in req if t in called) / len(req)) if req else 1.0
        for req in options
    )


def _counts_as_row(item: object) -> bool:
    """A finding (or its dict) is a row unless it is marked; anything else is a row."""
    if isinstance(item, Mapping) or hasattr(item, "evidence"):
        return is_row(item)  # type: ignore[arg-type]
    return True


def _finding_counts(run: AgentRun) -> list[int]:
    """Per tool result, both its length and its number of rows (summary and "showing M
    of N" findings left out): an answer may state either count."""
    counts: list[int] = []
    for r in run.tool_results:
        if isinstance(r.result, list):
            counts.append(len(r.result))
            counts.append(sum(1 for f in r.result if _counts_as_row(f)))
    return counts


def score_run(scenario: dict, run: AgentRun, skill_body: str = "") -> dict:
    cov = coverage(scenario, set(run.trajectory))
    answer = run.final_answer or ""
    goal = _goal_reached(scenario.get("goal_keywords", []), answer.lower())
    goal_reached = bool(goal) and run.error is None
    grounded: bool | None = None
    unsupported_names: tuple[str, ...] = ()
    unsupported_numbers: tuple[str, ...] = ()
    attribution: str | None = None
    attribution_lines: dict[str, str] = {}
    facts: str | None = None
    fact_lines: dict[str, str] = {}
    if run.error is None:
        # The model's own numeric arguments (`limit=50`) are sources: an answer may
        # report its own parameters. String and boolean arguments are not.
        arguments = [str(v) for r in run.tool_results for v in r.args.values()
                     if isinstance(v, int | float) and not isinstance(v, bool)]
        sources = [task_as_sent(scenario), IDENTITY, skill_body] + [
            json.dumps(r.result, ensure_ascii=False, default=str) for r in run.tool_results
        ] + arguments
        g = check_answer(
            answer, sources,
            finding_counts=_finding_counts(run),
            allowed_derived=scenario.get("allowed_derived", ()),
            allowed_names=scenario.get("allowed_names", ()),
        )
        grounded = g.grounded
        unsupported_names, unsupported_numbers = g.unsupported_names, g.unsupported_numbers
        if scenario.get("attribution"):
            attribution_lines = score_attribution(answer, scenario["attribution"])
            attribution = attribution_lines["overall"]
        if scenario.get("facts"):
            fact_lines = score_facts(answer, scenario["facts"])
            facts = fact_lines["overall"]
    return {
        "coverage": cov,
        "goal_reached": goal_reached,
        "passed": cov == 1.0 and goal_reached,
        "trajectory": run.trajectory,
        "error": run.error,
        "grounded": grounded,
        "unsupported_names": unsupported_names,
        "unsupported_numbers": unsupported_numbers,
        "attribution": attribution,
        "attribution_lines": attribution_lines,
        "facts": facts,
        "fact_lines": fact_lines,
        "seconds": run.seconds,
        "completion_tokens": run.completion_tokens,
        "answer": answer,
        "tool_results": run.tool_results,
    }


def load_scenario(path: Path) -> dict:
    """Load a scenario file. `extends: <stem>` loads <stem>.yaml from the same
    directory first; the child's keys replace the parent's, except `mocks`, which are
    merged per tool name. One level only."""
    scenario = yaml.safe_load(path.read_text())
    parent_stem = scenario.pop("extends", None)
    if parent_stem is None:
        return _checked(scenario, path)
    parent = yaml.safe_load((path.parent / f"{parent_stem}.yaml").read_text())
    if "extends" in parent:
        raise ValueError(f"{path.name}: parent {parent_stem!r} itself has extends")
    merged = {**parent, **scenario}
    merged["mocks"] = {**parent.get("mocks", {}), **scenario.get("mocks", {})}
    return _checked(merged, path)


def _checked(scenario: dict, path: Path) -> dict:
    """Fail when a scenario loads, not when it is scored, if its facts are malformed."""
    if scenario.get("facts"):
        if not isinstance(scenario["facts"], Mapping):
            raise ValueError(f"{path.name}: facts must be a mapping of KEY to a fact")
        try:
            validate_facts(scenario["facts"], list(scenario.get("attribution") or ()))
        except ValueError as e:
            raise ValueError(f"{path.name}: {e}") from e
    return scenario


async def run_scenario(client: ModelClient, scenario: dict, *,
                       skills_ref: str | None = None) -> dict:
    """Run one scenario end-to-end and score it."""
    skill_body = load_skill_body(scenario["skill"], skills_ref)
    system = f"{IDENTITY}\n\n{skill_body}"
    tools = await combined_tool_schemas()
    run = await client.run_agent(system, task_as_sent(scenario), tools, make_mock_fn(scenario))
    return score_run(scenario, run, skill_body)
