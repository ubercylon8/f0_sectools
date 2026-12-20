"""Shape-only lines for the --crypto-shape mode of the Defender and Tenable smoke scripts.

Shared by both (each script run as `python scripts/x.py` finds this by its bare name).
"""
from __future__ import annotations

import re
from typing import Any

from f0_sectools_core.paging import is_row

_NUMBER = re.compile(r"(?:.*: )?\d+")
_AT_LEAST = re.compile(r"(?:.*: )?at least \d+")


def _value_kind(value: str) -> str:
    """What kind of value an evidence field holds, never the value."""
    if value == "not read":
        return "not-read"
    if value.startswith("not computed"):
        return "not-computed"
    if _AT_LEAST.fullmatch(value):
        return "at-least"
    if _NUMBER.fullmatch(value):
        return "number"
    return "text"


def crypto_shape_lines(label: str, findings: list[Any]) -> list[str]:
    """One line per finding: its type, whether it is the summary, and each evidence key with
    the kind of its value. No title, name or figure from the platform is in a line."""
    if not findings:
        return [f"{label}: no findings"]
    lines = []
    for f in findings:
        kinds = " ".join(
            f"{e.key}={_value_kind(e.value)}" for e in f.evidence if e.key != "part")
        lines.append(
            f"{label}: {f.finding_type.value} summary={'no' if is_row(f) else 'yes'} [{kinds}]")
    return lines

