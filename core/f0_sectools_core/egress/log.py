"""Local, append-only log of what was returned to the model in cloud mode."""
from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from f0_sectools_core.redaction.redact import redact_obj

_TRUE = {"1", "true", "yes", "on"}


def egress_dir() -> Path:
    env = os.environ.get("F0_EGRESS_DIR")
    return Path(env).expanduser() if env else Path.home() / ".f0sectools" / "egress"


def canonical_payload(findings: list[dict[str, Any]]) -> bytes:
    return json.dumps(
        findings, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def _write_private(path: Path, data: bytes, flags: int) -> None:
    fd = os.open(path, flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)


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
    if os.environ.get("F0_EGRESS_LOG_PAYLOAD", "").strip().lower() in _TRUE:
        payloads = directory / "payloads"
        payloads.mkdir(mode=0o700, exist_ok=True)
        _write_private(
            payloads / f"{digest}.json", body, os.O_WRONLY | os.O_CREAT | os.O_TRUNC
        )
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
    _write_private(
        directory / "egress.log",
        line.encode("utf-8"),
        os.O_WRONLY | os.O_APPEND | os.O_CREAT,
    )
