"""The model-boundary switch: is the model on this host (local) or a cloud API?"""
from __future__ import annotations

import os
import sys
from typing import Literal

ENV_VAR = "F0_MODEL_BOUNDARY"


def model_boundary() -> Literal["local", "cloud"]:
    """Read from the environment on every call. Unset, empty or ``local`` is
    local; any other value is cloud, so a typo fails toward the stricter mode."""
    value = os.environ.get(ENV_VAR, "").strip().lower()
    return "local" if value in ("", "local") else "cloud"


def is_cloud() -> bool:
    return model_boundary() == "cloud"


def announce_boundary(server: str) -> None:
    """Print one start-up line to stderr (stdout is the MCP stdio channel).

    The line names the value as typed unless it is ``cloud``: ``off`` also means
    cloud here, and a line claiming ``=cloud`` would hide that. It also says
    whether payload copies are on, since an unrecognised value of
    ``F0_EGRESS_LOG_PAYLOAD`` silently means off.
    """
    if not is_cloud():
        return
    from .log import egress_dir, payloads_enabled

    raw = os.environ.get(ENV_VAR, "")
    if raw.strip().lower() == "cloud":
        setting = f"{ENV_VAR}=cloud"
    else:
        setting = f"{ENV_VAR}={raw[:40]!r} is not local, so it is treated as cloud"
    log_path = egress_dir() / "egress.log"
    payloads = "on" if payloads_enabled() else "off"
    print(
        f"f0-{server}: {setting} - tool output may reach a cloud model; "
        f"gated writes are refused; every result is logged to {log_path}; "
        f"payload copies are {payloads}",
        file=sys.stderr,
    )
