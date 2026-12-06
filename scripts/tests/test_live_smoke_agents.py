"""Offline test of the agents smoke script's formatting (the script is never run in CI)."""
from __future__ import annotations

from f0_sectools_core.schema.findings import Entity, EntityKind, Finding, FindingType, Severity

from scripts.live_smoke_agents import format_findings


def _finding() -> Finding:
    return Finding(
        source="agents", finding_type=FindingType.risk, severity=Severity.high,
        title="t", entity=Entity(kind=EntityKind.app, id="a-1", name="Invented Bot"))


def test_names_appear_only_with_show_names():
    findings = [_finding()]
    default = format_findings("list_cloud_agents", findings)
    assert "risk=1" in default and "Invented Bot" not in default
    assert "Invented Bot" in format_findings("list_cloud_agents", findings, show_names=True)
