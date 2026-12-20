"""The --crypto-shape mode of the Defender and Tenable smoke scripts: what it prints must
hold no title, name or figure from the platform, only each finding's type, whether it is
the summary, and the kind of value in each evidence field."""
from __future__ import annotations

import sys
from pathlib import Path

from f0_sectools_core.paging import summary_finding
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    Severity,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # scripts/ importable, as when run
import crypto_shape  # noqa: E402

from scripts import live_smoke_defender, live_smoke_tenable  # noqa: E402

lines = crypto_shape.crypto_shape_lines

HOST = "srv-07.corp.example"
ISSUER = "Example Issuing CA 1"


def _summary(source: str) -> Finding:
    return summary_finding(source, f"Certificates: 4242 of 9191 are weak ({ISSUER})", [
        Evidence(key="scope", value=f"stores of Windows devices at {HOST}"),
        Evidence(key="issued_weak", value="165"),
        Evidence(key="issued_expired", value="at least 5000"),
        Evidence(key="devices_with_1x_located", value="not read"),
        Evidence(key="tls12_without_tls13", value="not computed: the TLS 1.3 offered list is cut"),
        Evidence(key="check_1", value="TLS 1.0 offered: 12"),
        Evidence(key="check_2", value="TLS 1.1 offered: at least 5000"),
        Evidence(key="groups_complete", value="yes"),
    ])


def _row(source: str) -> Finding:
    return Finding(
        source=source, finding_type=FindingType.misconfig, severity=Severity.high,
        title=f"{HOST}: 3 weak-cryptography checks",
        entity=Entity(kind=EntityKind.host, id="00000000-0000-4000-8000-000000000007", name=HOST),
        evidence=[Evidence(key="weak_checks", value="TLS 1.0 offered; TLS 1.1 offered"),
                  Evidence(key="issuer", value=ISSUER)])


def test_shape_lines_name_type_summary_and_the_kind_of_each_value():
    out = lines("certificates", [_summary("x"), _row("x")])
    assert out == [
        "certificates: posture summary=yes [scope=text issued_weak=number "
        "issued_expired=at-least devices_with_1x_located=not-read "
        "tls12_without_tls13=not-computed check_1=number check_2=at-least "
        "groups_complete=text]",
        "certificates: misconfig summary=no [weak_checks=text issuer=text]",
    ]


def test_shape_lines_hold_no_title_name_or_figure():
    text = "\n".join(lines("certificates", [_summary("x"), _row("x")]))
    for leaked in ("4242", "9191", "165", "5000", HOST, "srv-07", ISSUER, "Example",
                   "Certificates:", "weak-cryptography", "corp.example", "TLS 1.0"):
        assert leaked not in text, leaked


def test_shape_lines_for_no_findings():
    assert lines("platforms", []) == ["platforms: no findings"]


def test_both_smoke_scripts_use_the_one_shared_helper():
    assert live_smoke_defender.crypto_shape_lines is lines
    assert live_smoke_tenable.crypto_shape_lines is lines
