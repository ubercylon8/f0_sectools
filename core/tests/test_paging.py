import pytest
from f0_sectools_core.paging import (
    MAX_LIMIT,
    clamp_limit,
    is_row,
    more_available_finding,
    summary_finding,
    truncation_finding,
)
from f0_sectools_core.schema.findings import Evidence, Finding


def test_clamp_limit_normal():
    assert clamp_limit(25) == 25
    assert clamp_limit(1) == 1


def test_clamp_limit_over_max_is_capped():
    assert clamp_limit(10000) == MAX_LIMIT


def test_clamp_limit_below_one_floors_to_one():
    assert clamp_limit(0) == 1
    assert clamp_limit(-5) == 1


def test_clamp_limit_invalid_returns_default():
    assert clamp_limit("abc") == 25
    assert clamp_limit(None) == 25


def test_more_available_with_total():
    f = more_available_finding("tenable", shown=25, total=210)
    assert f.finding_type.value == "posture"
    assert f.severity.value == "info"
    assert "25 of 210" in f.title


def test_more_available_without_total():
    f = more_available_finding("defender", shown=25)
    assert "more results available" in f.title


def test_truncation_finding_reports_a_known_total():
    f = truncation_finding("intune", shown=25, fetched=25, total=1000)
    assert f is not None
    assert "Showing 25 of 1000" in f.title


def test_truncation_finding_is_silent_when_the_total_fits():
    assert truncation_finding("intune", shown=9, fetched=9, total=9) is None


def test_a_known_total_overrides_a_stale_has_more_signal():
    # Graph can send @odata.nextLink on a page that is nonetheless complete;
    # an authoritative count settles it.
    assert truncation_finding("intune", shown=9, fetched=9, total=9, has_more=True) is None


def test_truncation_finding_falls_back_to_has_more():
    f = truncation_finding("limacharlie", shown=25, fetched=25, has_more=True)
    assert f is not None
    assert "more results available" in f.title


def test_truncation_finding_is_silent_without_any_signal():
    assert truncation_finding("tenable", shown=5, fetched=5) is None


def test_client_side_refinement_is_not_truncation():
    # 40 records fetched, 3 survived a client-side refinement, and the platform
    # holds exactly 40. Nothing was cut — telling the caller to raise `limit`
    # would send them after rows that do not exist.
    assert truncation_finding("defender", shown=3, fetched=40, total=40) is None


def test_summary_finding_is_marked_and_leads_with_the_mark():
    f = summary_finding(
        "entra", "12 users at risk", [Evidence(key="at_risk", value="12")], hint="Review them."
    )
    assert f.finding_type.value == "posture"
    assert f.severity.value == "info"
    assert f.entity is not None
    assert (f.entity.kind.value, f.entity.id) == ("tenant", "entra")
    assert [(e.key, e.value) for e in f.evidence] == [("part", "summary"), ("at_risk", "12")]
    assert f.recommended_action is not None
    assert f.recommended_action.summary == "Review them."
    assert summary_finding("entra", "t", []).recommended_action is None
    with pytest.raises(ValueError):
        summary_finding("entra", "t", [Evidence(key="part", value="row")])


def test_more_available_note_is_marked():
    f = more_available_finding("defender", shown=25, total=210)
    assert [(e.key, e.value) for e in f.evidence] == [
        ("part", "note"), ("shown", "25"), ("total", "210"),
    ]
    assert [e.key for e in more_available_finding("defender", shown=25).evidence] == [
        "part", "shown",
    ]


def test_is_row_reads_models_and_dumped_dicts():
    note = more_available_finding("defender", shown=1)
    summary = summary_finding("defender", "s", [])
    row = Finding(source="defender", finding_type="posture", severity="info", title="r")
    assert not is_row(note)
    assert not is_row(summary)
    assert is_row(row)
    assert not is_row(note.model_dump())
    assert not is_row(summary.model_dump(mode="json"))
    assert is_row(row.model_dump())
    assert is_row({"title": "x"})
    assert is_row({"evidence": None})


def test_permission_missing_finding_is_a_row():
    assert is_row(Finding.permission_missing("defender", "Machine.Read.All", "read devices"))


def test_is_row_mark_is_only_the_first_pair_with_a_known_value():
    def mk(*pairs):
        return Finding(
            source="x", finding_type="posture", severity="info", title="t",
            evidence=[Evidence(key=k, value=v) for k, v in pairs],
        )

    for f in (
        mk(("host", "a"), ("part", "note")),          # part elsewhere
        mk(("part", "stdout"), ("host", "a")),        # first, other value
        mk(("part", "row")),
    ):
        assert is_row(f)
        assert is_row(f.model_dump())
    assert not is_row(mk(("part", "summary"), ("n", "1")))
    assert not is_row(mk(("part", "note")).model_dump())


def test_is_row_tolerates_non_dict_evidence_in_a_dict_finding():
    assert is_row({"evidence": ["part", "note"]})
    assert is_row({"evidence": [None]})
