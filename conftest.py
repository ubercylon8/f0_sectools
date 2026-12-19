"""Repo-wide test isolation: the suite must not depend on the developer's shell."""
import pytest


@pytest.fixture(autouse=True)
def _clean_egress_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test may read the operator's boundary switch or write to the real egress dir."""
    for name in ("F0_MODEL_BOUNDARY", "F0_EGRESS_DIR", "F0_EGRESS_LOG_PAYLOAD"):
        monkeypatch.delenv(name, raising=False)
