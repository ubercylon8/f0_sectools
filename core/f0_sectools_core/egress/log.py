"""Local, append-only log of what was returned to the model in cloud mode."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from f0_sectools_core.redaction.redact import redact_obj

_TRUE = {"1", "true", "yes", "on"}


def egress_dir() -> Path:
    env = os.environ.get("F0_EGRESS_DIR")
    return Path(env).expanduser() if env else Path.home() / ".f0sectools" / "egress"


def payloads_enabled() -> bool:
    """``F0_EGRESS_LOG_PAYLOAD``: on only for a recognised true value."""
    return os.environ.get("F0_EGRESS_LOG_PAYLOAD", "").strip().lower() in _TRUE


def canonical_payload(findings: list[dict[str, Any]]) -> bytes:
    return json.dumps(
        findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _write_once(fd: int, data: bytes) -> None:
    """One write call, never retried: a single append is what keeps lines from
    concurrent calls whole. A short count (a full disk) is a failure."""
    written = os.write(fd, data)
    if written != len(data):
        raise OSError(f"short write: {written} of {len(data)} bytes")


def _append_line(path: Path, line: bytes) -> None:
    """Append one line with a single write.

    A failed write can leave the file ending in a partial line with no newline.
    That result was withheld, so the fragment stays as the trace of it, but the
    next line must not be glued onto it: start on a fresh line instead.

    The check is not atomic with the write. A concurrent writer caught
    mid-write looks like a fragment, and the extra newline then leaves an empty
    line. That is harmless and rare; a lock here would be a new way for the
    log, and so for every tool call, to fail. Readers skip empty lines.
    """
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        size = os.fstat(fd).st_size
        if size:
            os.lseek(fd, size - 1, os.SEEK_SET)
            if os.read(fd, 1) != b"\n":
                line = b"\n" + line
        _write_once(fd, line)  # O_APPEND: lands at the end wherever the offset is
    finally:
        os.close(fd)


def _store_payload(payloads: Path, digest: str, body: bytes) -> None:
    """Write to a private temporary file, then rename it onto ``<sha256>.json``,
    so a failed rewrite of a repeated result never cuts the stored copy short."""
    fd, tmp = tempfile.mkstemp(dir=payloads, prefix=f".{digest}.", suffix=".tmp")
    try:
        try:
            _write_once(fd, body)
        finally:
            os.close(fd)
        os.replace(tmp, payloads / f"{digest}.json")
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def record_egress(
    server: str,
    tool: str,
    args: Mapping[str, Any],
    findings: list[dict[str, Any]],
) -> None:
    """Append one JSON line for a tool result. Raises on any failure: a result
    that cannot be logged must not be returned."""
    directory = egress_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    body = canonical_payload(findings)
    digest = hashlib.sha256(body).hexdigest()
    if payloads_enabled():
        payloads = directory / "payloads"
        payloads.mkdir(mode=0o700, exist_ok=True)
        _store_payload(payloads, digest, body)
    entry = {
        "ts": datetime.now(UTC).isoformat(),
        "server": server,
        "tool": tool,
        "args": redact_obj(dict(args)),
        "findings": len(findings),
        "bytes": len(body),
        "sha256": digest,
    }
    line = json.dumps(entry, default=str, ensure_ascii=False) + "\n"
    _append_line(directory / "egress.log", line.encode("utf-8"))
