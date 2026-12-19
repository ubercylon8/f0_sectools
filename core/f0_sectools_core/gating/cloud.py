"""Cloud-boundary refusal for gated write tools.

``GatedAction._authorize`` is the hard stop; ``cloud_refusal`` lets a tool
return the same refusal as a finding up front, before it resolves a target or
publishes an approval request.
"""
from __future__ import annotations

from f0_sectools_core.egress.mode import is_cloud
from f0_sectools_core.schema.findings import (
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Severity,
)


def cloud_refusal(source: str, action_name: str) -> Finding | None:
    """None when the model is local; in cloud, the finding a gated tool returns."""
    if not is_cloud():
        return None
    return Finding(
        source=source,
        finding_type=FindingType.action,
        severity=Severity.info,
        title=f"Action {action_name} not taken: gated writes are refused "
        "while tool results go to a hosted model",
        evidence=[Evidence(key="model_boundary", value="cloud")],
        recommended_action=RecommendedAction(
            summary="Perform this action in the vendor console, or from a session "
            "started without F0_MODEL_BOUNDARY=cloud. Do not retry it here.",
            gated_action=action_name,
            confidence="high",
        ),
    )
