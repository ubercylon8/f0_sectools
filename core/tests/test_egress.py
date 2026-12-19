import hashlib
import json
import os
import threading
from datetime import datetime
from pathlib import Path

import pytest
from f0_sectools_core.egress.log import canonical_payload, egress_dir, record_egress
from f0_sectools_core.egress.mode import ENV_VAR, announce_boundary, is_cloud, model_boundary
from f0_sectools_core.redaction.patterns import REDACTED


@pytest.fixture(autouse=True)
def _egress_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_EGRESS_DIR", str(tmp_path))


def _lines(tmp_path):
    return (tmp_path / "egress.log").read_text().splitlines()


@pytest.mark.parametrize("value,expected", [
    (None, "local"), ("", "local"), ("local", "local"), ("LOCAL", "local"),
    (" local ", "local"), ("cloud", "cloud"), ("Cloud", "cloud"),
    (" cloud ", "cloud"), ("clod", "cloud"), ("true", "cloud"),
])
def test_model_boundary_values(monkeypatch, value, expected):
    if value is None:
        monkeypatch.delenv(ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(ENV_VAR, value)
    assert model_boundary() == expected
    assert is_cloud() == (expected == "cloud")


def test_egress_dir_default_and_override(tmp_path, monkeypatch):
    assert egress_dir() == tmp_path
    monkeypatch.delenv("F0_EGRESS_DIR")
    assert egress_dir() == Path.home() / ".f0sectools" / "egress"


def test_canonical_payload_is_compact_sorted_utf8():
    assert canonical_payload([{"b": "ñ", "a": 1}]) == '[{"a":1,"b":"ñ"}]'.encode()


def test_record_writes_one_line_with_the_spec_fields(tmp_path):
    findings = [{"title": "t", "severity": "info"}]
    record_egress("defender", "list_incidents", {"limit": 5}, findings)
    line = json.loads(_lines(tmp_path)[0])
    body = canonical_payload(findings)
    assert set(line) == {"ts", "server", "tool", "args", "findings", "bytes", "sha256"}
    assert (line["server"], line["tool"], line["args"]) == (
        "defender", "list_incidents", {"limit": 5},
    )
    assert (line["findings"], line["bytes"]) == (1, len(body))
    assert line["sha256"] == hashlib.sha256(body).hexdigest()
    assert line["ts"].endswith("+00:00")


def test_empty_result_is_logged_with_zero_findings(tmp_path):
    record_egress("defender", "list_incidents", {}, [])
    line = json.loads(_lines(tmp_path)[0])
    assert (line["findings"], line["bytes"]) == (0, 2)


def test_secret_named_argument_is_redacted(tmp_path):
    record_egress("defender", "isolate", {"confirmation_token": "abc123"}, [])
    text = (tmp_path / "egress.log").read_text()
    assert json.loads(text.splitlines()[0])["args"]["confirmation_token"] == REDACTED
    assert "abc123" not in text


def test_unserialisable_argument_is_stringified(tmp_path):
    record_egress("defender", "t", {"since": datetime(2026, 1, 2), "p": Path("/x")}, [])
    args = json.loads(_lines(tmp_path)[0])["args"]
    assert isinstance(args["since"], str) and isinstance(args["p"], str)
    assert args["p"] == "/x"


def test_payload_not_stored_by_default(tmp_path):
    record_egress("defender", "t", {}, [{"a": 1}])
    assert not (tmp_path / "payloads").exists()


def test_payload_stored_on_request(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_EGRESS_LOG_PAYLOAD", "true")
    findings = [{"a": 1}]
    record_egress("defender", "t", {}, findings)
    sha = json.loads(_lines(tmp_path)[0])["sha256"]
    stored = tmp_path / "payloads" / f"{sha}.json"
    assert stored.read_bytes() == canonical_payload(findings)
    assert stored.stat().st_mode & 0o077 == 0


def test_payload_failure_raises_and_writes_no_line(tmp_path, monkeypatch):
    monkeypatch.setenv("F0_EGRESS_LOG_PAYLOAD", "true")
    (tmp_path / "payloads").write_text("not a directory")
    with pytest.raises(OSError):
        record_egress("defender", "t", {}, [{"a": 1}])
    log = tmp_path / "egress.log"
    assert not log.exists() or log.read_text() == ""


def test_unwritable_log_raises(tmp_path, monkeypatch):
    blocker = tmp_path / "blocker"
    blocker.write_text("x")
    monkeypatch.setenv("F0_EGRESS_DIR", str(blocker))
    with pytest.raises(OSError):
        record_egress("defender", "t", {}, [])


def _short_writes(monkeypatch):
    """Make every os.write land all but its last byte, as on a full disk."""
    real = os.write

    def short(fd, data):
        data = bytes(data)
        return real(fd, data[:-1]) if len(data) > 1 else 0

    monkeypatch.setattr(os, "write", short)
    return real


def test_short_log_write_raises(tmp_path, monkeypatch):
    _short_writes(monkeypatch)
    with pytest.raises(OSError):
        record_egress("defender", "t", {"limit": 1}, [{"a": 1}])


def test_line_after_a_torn_fragment_starts_on_its_own_line(tmp_path):
    """A failed write can leave a partial line with no newline. Its result was
    withheld; the next result's line must still be readable on its own."""
    log = tmp_path / "egress.log"
    log.write_bytes(b'{"ts": "2026-01-02T03:04:05+00:00", "serv')
    record_egress("defender", "list_things", {"limit": 1}, [{"a": 1}])
    lines = _lines(tmp_path)
    assert lines[0] == '{"ts": "2026-01-02T03:04:05+00:00", "serv'
    assert len(lines) == 2
    assert json.loads(lines[1])["tool"] == "list_things"


def test_a_short_write_does_not_swallow_the_next_line(tmp_path, monkeypatch):
    real_write = os.write

    def half(fd, data):
        return real_write(fd, bytes(data)[: len(data) // 2])

    with monkeypatch.context() as full_disk:
        # Half the line lands, as when the disk fills mid-write.
        full_disk.setattr(os, "write", half)
        with pytest.raises(OSError):
            record_egress("defender", "first", {}, [{"a": 1}])
    record_egress("defender", "second", {}, [{"a": 2}])
    record_egress("defender", "third", {}, [{"a": 3}])
    parsed = []
    for line in _lines(tmp_path):
        try:
            parsed.append(json.loads(line)["tool"])
        except json.JSONDecodeError:
            pass
    assert parsed == ["second", "third"]
    assert "" not in _lines(tmp_path)  # the repair adds no blank line


def test_repeated_payload_keeps_the_stored_copy_when_the_rewrite_fails(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("F0_EGRESS_LOG_PAYLOAD", "true")
    findings = [{"title": "same result twice"}]
    record_egress("defender", "t", {}, findings)
    sha = json.loads(_lines(tmp_path)[0])["sha256"]
    stored = tmp_path / "payloads" / f"{sha}.json"
    real = _short_writes(monkeypatch)
    with pytest.raises(OSError):
        record_egress("defender", "t", {}, findings)
    monkeypatch.setattr(os, "write", real)
    assert stored.read_bytes() == canonical_payload(findings)
    assert [p.name for p in (tmp_path / "payloads").iterdir()] == [f"{sha}.json"]
    assert len(_lines(tmp_path)) == 1


def test_log_and_dir_are_private(tmp_path, monkeypatch):
    target = tmp_path / "e"
    monkeypatch.setenv("F0_EGRESS_DIR", str(target))
    record_egress("defender", "t", {}, [])
    assert target.stat().st_mode & 0o077 == 0
    assert (target / "egress.log").stat().st_mode & 0o077 == 0


def test_concurrent_appends_do_not_interleave(tmp_path):
    findings = [{"title": "x" * 2000}]

    def work():
        for _ in range(25):
            record_egress("defender", "t", {"limit": 1}, findings)

    threads = [threading.Thread(target=work) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # An empty line is allowed: the fragment check can catch another writer
    # mid-write and start on a fresh line (see _append_line). What must hold is
    # that all 500 records are there and each one parses.
    lines = [ln for ln in _lines(tmp_path) if ln]
    assert len(lines) == 500
    for ln in lines:
        json.loads(ln)


def test_announce_is_silent_when_local(capsys):
    announce_boundary("defender")
    cap = capsys.readouterr()
    assert cap.err == "" and cap.out == ""


_ANNOUNCE_TAIL = (
    " - tool output may reach a cloud model; gated writes are refused; "
    "every result is logged to {log}; payload copies are {payloads}\n"
)


def _announced(capsys):
    cap = capsys.readouterr()
    assert cap.out == ""
    assert len(cap.err.splitlines()) == 1
    return cap.err


@pytest.mark.parametrize("value", ["cloud", " Cloud ", "CLOUD"])
def test_announce_names_the_mode_when_cloud(capsys, monkeypatch, tmp_path, value):
    monkeypatch.setenv(ENV_VAR, value)
    announce_boundary("defender")
    assert _announced(capsys) == "f0-defender: F0_MODEL_BOUNDARY=cloud" + _ANNOUNCE_TAIL.format(
        log=tmp_path / "egress.log", payloads="off"
    )
    assert os.environ[ENV_VAR] == value


@pytest.mark.parametrize("value", ["off", "false", "0", "no", "clod"])
def test_announce_shows_a_non_cloud_value_as_typed(capsys, monkeypatch, tmp_path, value):
    """`off` means cloud here; the line must not claim the operator typed `cloud`."""
    monkeypatch.setenv(ENV_VAR, value)
    announce_boundary("defender")
    assert _announced(capsys) == (
        f"f0-defender: F0_MODEL_BOUNDARY={value!r} is not local, so it is treated as cloud"
        + _ANNOUNCE_TAIL.format(log=tmp_path / "egress.log", payloads="off")
    )


def test_announce_truncates_a_long_value(capsys, monkeypatch):
    monkeypatch.setenv(ENV_VAR, "x" * 100)
    announce_boundary("defender")
    err = _announced(capsys)
    assert f"F0_MODEL_BOUNDARY={'x' * 40!r} is not local" in err
    assert "x" * 41 not in err


@pytest.mark.parametrize(
    "payload,shown",
    [(None, "off"), ("true", "on"), ("YES", "on"), ("1", "on"), ("ture", "off"), ("", "off")],
)
def test_announce_says_whether_payload_copies_are_on(capsys, monkeypatch, payload, shown):
    monkeypatch.setenv(ENV_VAR, "cloud")
    if payload is None:
        monkeypatch.delenv("F0_EGRESS_LOG_PAYLOAD", raising=False)
    else:
        monkeypatch.setenv("F0_EGRESS_LOG_PAYLOAD", payload)
    announce_boundary("defender")
    assert _announced(capsys).endswith(f"; payload copies are {shown}\n")
