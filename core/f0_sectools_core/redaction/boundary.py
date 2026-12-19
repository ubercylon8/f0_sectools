"""The last line of defence on a tool's return path: nothing escapes unredacted.

Every server maps the errors it *expects* -- auth, permission, licensing, rate
limit -- into posture findings. What is left over is the problem: a DNS or TLS
failure, an HTTP status no mapper claims, or a bug in our own mapping code.
Those propagate out of the tool, past the server's ``_render``, and reach the
MCP client as a raw exception string. That breaks two Critical Rules at once --
the text never passes through redaction (Rule 3), and the tool returns no
finding at all (Rule 4).

``guarded_tool`` closes that path once, here, so that no server has to remember
to. It is applied *beneath* ``@mcp.tool()`` on every registered tool, which is
the only place wide enough to catch a failure in client construction, in the
tool body, and in the mapping code alike.

Deliberately catches ``Exception`` and not ``BaseException``: cancellation and
interrupts must keep propagating so a shutting-down server actually shuts down.

Being on every return path also makes it the place for the cloud model
boundary. When ``F0_MODEL_BOUNDARY`` is not local, the wrapper writes each
result's line to the egress log (``core/egress``) before returning it, the
error findings above included. A result whose line cannot be written is
withheld: the tool returns one finding saying so, with no data in it. When the
boundary is local, the result is returned as it is and nothing is written.
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from typing import Any, TypeVar, cast

from f0_sectools_core.egress.log import record_egress
from f0_sectools_core.egress.mode import is_cloud
from f0_sectools_core.redaction.redact import redact_finding
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Severity,
)

__all__ = [
    "MAX_ERROR_CHARS",
    "egress_withheld_finding",
    "guarded_tool",
    "unexpected_error_finding",
]

# An exception message can carry an entire HTTP response body. Bounded output is
# a repo rule, and an unbounded error is the worst kind of context flood --
# it arrives exactly when the model is already off its intended path.
MAX_ERROR_CHARS = 300


def unexpected_error_finding(source: str, capability: str, exc: BaseException) -> Finding:
    """A posture finding standing in for an error no server mapper claimed.

    The title carries "temporarily unavailable" on purpose: that string is one
    of ``core/reports``' DEGRADATION_MARKERS, so a generated report files this
    under coverage ("not assessed") rather than counting an infrastructure
    failure as a security finding.

    The message is included, truncated, and left to the standard redaction pass
    -- Critical Rule 3 requires stripping secrets from error text, not
    discarding the text, and a caller with no detail cannot act.
    """
    detail = str(exc)
    if len(detail) > MAX_ERROR_CHARS:
        detail = detail[:MAX_ERROR_CHARS] + "…"

    # A gated write runs the platform call first and records the audit entry
    # after it. If that record fails, the state change ALREADY HAPPENED, and
    # reporting it as a degradation would say the opposite. Any exception may
    # opt out of the degradation wording by carrying `action_executed = True`;
    # duck-typed so this module keeps no dependency on core/gating.
    if getattr(exc, "action_executed", False):
        return Finding(
            source=source,
            finding_type=FindingType.action,
            severity=Severity.high,
            title=f"{capability} EXECUTED on the platform but was not audited "
            f"({type(exc).__name__}) — do not retry",
            entity=Entity(kind=EntityKind.tenant, id=source),
            evidence=[
                Evidence(key="error_type", value=type(exc).__name__),
                Evidence(key="error", value=detail),
                Evidence(key="action_executed", value="true"),
            ],
            recommended_action=RecommendedAction(
                summary="The action took effect. Do NOT retry — a retry would "
                "repeat it. Record it manually, then fix the audit trail "
                "(disk space and permissions on $F0_GATING_DIR).",
            ),
        )

    return Finding(
        source=source,
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=f"{capability} temporarily unavailable — unexpected {type(exc).__name__}",
        entity=Entity(kind=EntityKind.tenant, id=source),
        evidence=[
            Evidence(key="error_type", value=type(exc).__name__),
            Evidence(key="error", value=detail),
        ],
        recommended_action=RecommendedAction(
            summary="Retry once. If it persists, check host connectivity and the "
            "platform's service health before treating it as a data finding.",
        ),
    )


def egress_withheld_finding(source: str, capability: str, exc: BaseException) -> Finding:
    """Stands in for a result that could not be logged in cloud mode.

    This is the one thing returned without a log line, so it carries no data:
    only the exception type, never its text.
    """
    return Finding(
        source=source,
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=f"{capability} temporarily unavailable — result withheld, "
        "egress log not writable",
        entity=Entity(kind=EntityKind.tenant, id=source),
        evidence=[Evidence(key="error_type", value=type(exc).__name__)],
        recommended_action=RecommendedAction(
            summary="Fix space and permissions on $F0_EGRESS_DIR, or work from a "
            "session started without F0_MODEL_BOUNDARY=cloud.",
        ),
    )


F = TypeVar("F", bound=Callable[..., Awaitable[list[dict[str, Any]]]])


def guarded_tool(source: str) -> Callable[[F], F]:
    """Turn any unmapped exception into one redacted finding.

    In cloud mode, also log the result (or that finding) before returning it,
    and return ``egress_withheld_finding`` instead of a result it cannot log.

    ``functools.wraps`` keeps ``__name__``/``__doc__``/``__wrapped__`` intact so
    the MCP layer still derives the same tool name, description and argument
    schema from the wrapped function -- the decorator must be invisible to
    schema generation, or it would silently change every tool's contract.
    """

    def decorate(fn: F) -> F:
        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> list[dict[str, Any]]:
            try:
                result = await fn(*args, **kwargs)
            except Exception as exc:
                finding = unexpected_error_finding(source, fn.__name__, exc)
                result = [redact_finding(finding).model_dump()]
            if not is_cloud():
                return result
            # Cloud mode: the result leaves the host only if its log line is
            # written first. Any failure here withholds it.
            try:
                arguments = inspect.signature(fn).bind_partial(*args, **kwargs).arguments
                record_egress(source, fn.__name__, arguments, result)
            except Exception as exc:
                withheld = egress_withheld_finding(source, fn.__name__, exc)
                return [redact_finding(withheld).model_dump()]
            return result

        return cast(F, wrapper)

    return decorate
