"""Pagination, truncation, and rate-limiting to keep payloads small-model-safe."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Severity,
)

DEFAULT_LIMIT = 25
MAX_LIMIT = 100

# Evidence key marking a finding that is not a row: a summary or a "showing M of N"
# note. The schema has no field for this, and type/severity/entity-kind also
# describe real rows, so the mark is an evidence pair, first in the list.
PART_KEY = "part"


def summary_finding(
    source: str, title: str, evidence: Sequence[Evidence], hint: str = ""
) -> Finding:
    """A summary of a whole result (totals from the full result, not the page).

    Marked with `part=summary` as its first evidence pair so `is_row` can tell it
    from a real row. The caller's evidence follows in the order given and must not
    itself carry a `part` key.
    """
    if any(e.key == PART_KEY for e in evidence):
        raise ValueError(f"evidence key {PART_KEY!r} is reserved for the summary mark")
    return Finding(
        source=source,
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=title,
        entity=Entity(kind=EntityKind.tenant, id=source),
        evidence=[Evidence(key=PART_KEY, value="summary"), *evidence],
        recommended_action=RecommendedAction(summary=hint) if hint else None,
    )


_NOT_ROW_MARKS = frozenset({"summary", "note"})


def is_row(finding: Finding | Mapping[str, Any]) -> bool:
    """True for a real row; false for a summary or note.

    The mark is the FIRST evidence pair, `part=summary` or `part=note`; a `part`
    key anywhere else, or first with another value, is ordinary row data.
    Accepts a Finding or its dumped dict (`model_dump()` shape); malformed
    evidence in a dict is treated as a row.
    """
    if isinstance(finding, Finding):
        first_key = finding.evidence[0].key if finding.evidence else None
        first_value = finding.evidence[0].value if finding.evidence else None
    else:
        evidence = finding.get("evidence") or []
        first = evidence[0] if isinstance(evidence, Sequence) and evidence else None
        if not isinstance(first, Mapping):
            return True
        first_key, first_value = first.get("key"), first.get("value")
    return not (first_key == PART_KEY and first_value in _NOT_ROW_MARKS)


def clamp_limit(limit: object, default: int = DEFAULT_LIMIT, maximum: int = MAX_LIMIT) -> int:
    """Bound a caller-supplied page size to [1, maximum]; invalid -> default.

    Small local models sometimes pass an oversized limit; an unbounded dump blows
    the context window and degrades tool accuracy (Critical Rule 5).
    """
    try:
        n: int = int(limit)  # type: ignore[call-overload]
    except (TypeError, ValueError):
        return default
    if n < 1:
        return 1
    return min(n, maximum)


def truncation_finding(
    source: str,
    shown: int,
    fetched: int,
    total: int | None = None,
    has_more: bool = False,
    hint: str = "",
) -> Finding | None:
    """A "showing M of N" note, or None when nothing was actually cut.

    Platform-free: each server extracts its own truncation signals (Graph's
    @odata.count/@odata.nextLink, a vendor `total`, or simply the length of a
    full list) and passes the numbers here, so the "did we hide anything?"
    decision is made once.

    `shown` is how many findings are being returned; `fetched` is how many
    records the platform handed back. They differ whenever a tool refines
    results client-side, and truncation is judged on `fetched` — a refinement
    that drops rows is not a page that was cut short, and reporting it as one
    tells the caller to raise a limit that will not help.

    A known `total` is authoritative: if it does not exceed what we fetched,
    there is nothing more, whatever other signals say.
    """
    if total is not None:
        if total > fetched:
            return more_available_finding(source, shown=shown, total=total, hint=hint)
        return None
    if has_more:
        return more_available_finding(source, shown=shown, hint=hint)
    return None


def more_available_finding(
    source: str, shown: int, total: int | None = None, hint: str = ""
) -> Finding:
    """An info finding signalling a truncated result set, so a model stops re-querying."""
    if total is not None:
        title = (
            f"Showing {shown} of {total} — narrow the filter or raise limit "
            f"(max {MAX_LIMIT}) to see more."
        )
    else:
        title = (
            f"Showing {shown}; more results available — narrow the filter or raise "
            f"limit (max {MAX_LIMIT}) to see more."
        )
    return Finding(
        source=source,
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=title,
        entity=Entity(kind=EntityKind.tenant, id=source),
        evidence=[
            Evidence(key=PART_KEY, value="note"),
            Evidence(key="shown", value=str(shown)),
            *([Evidence(key="total", value=str(total))] if total is not None else []),
        ],
        recommended_action=RecommendedAction(
            summary=hint or "Add a filter (severity_min, hostname) or raise limit to page further.",
        ),
    )
