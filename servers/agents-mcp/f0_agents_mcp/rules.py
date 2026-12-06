"""Risk rules over an inventory snapshot. Pure functions: no I/O, no clock.

A rule whose input was not read is not evaluated: ``matched`` never returns it
and ``not_evaluated`` lists it, so no count or member comes from missing data.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta

from f0_sectools_core.schema.findings import Severity

from .records import AgentRecord

# f0_posture's starting lists (control 15), which the team has not yet agreed.
TAKEOVER_ROLES = frozenset({
    "Global Administrator", "Privileged Role Administrator",
    "Privileged Authentication Administrator", "Security Administrator",
    "Conditional Access Administrator", "Hybrid Identity Administrator",
    "Application Administrator", "Cloud Application Administrator",
})
TAKEOVER_PERMISSIONS = frozenset({
    "RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
    "Application.ReadWrite.All", "Domain.ReadWrite.All",
})
IDLE_DAYS = 90

_REACH_PREFIXES = ("role:", "permission:", "delegated:", "agent-user-role:")


@dataclass(frozen=True)
class Rule:
    key: str
    title: str
    severity: Severity
    applies_to: str  # "endpoint" | "cloud"
    needs: frozenset[str]  # reads this rule cannot be decided without
    action: str  # one sentence for recommended_action
    # Reads whose absence leaves the rule evaluated but its member list possibly short.
    partial_without: frozenset[str] = frozenset()
    # The rule is also evaluated when at least ONE of these was read (and all of
    # ``needs`` were); empty means no such alternative.
    needs_one_of: frozenset[str] = frozenset()


# The reads reach is built from; without one, a reach-based list may be short.
_REACH_READS = frozenset({"roles", "app_permissions", "grants", "agent_users"})
# Agent identities that are not agent-tagged come only from this read; without it
# every cloud rule's member list may be short.
_IDENTITIES = frozenset({"agent_identities"})
_ENDPOINT_SOURCES = frozenset({"agent_table", "process_signals"})

RULES: tuple[Rule, ...] = (
    Rule("unowned_with_reach", "Unowned agent with reach", Severity.high, "cloud",
         frozenset({"owners"}),
         "Assign an owner or sponsor to this agent, or remove its roles, permissions and grants.",
         _REACH_READS | _IDENTITIES),
    Rule("takeover", "Agent can take over the tenant", Severity.high, "cloud",
         frozenset({"roles", "app_permissions"}),
         "Remove the privileged role or Graph permission, or confirm the agent needs it.",
         frozenset({"agent_users"}) | _IDENTITIES),
    Rule("auto_approve_on_server", "Self-approving agent on a server", Severity.high,
         "endpoint", frozenset({"agent_table"}),
         "Turn auto-approve off for this agent or remove it from the server."),
    Rule("unowned", "Unowned agent", Severity.medium, "cloud", frozenset({"owners"}),
         "Assign an owner or sponsor to this agent.", _IDENTITIES),
    Rule("tenant_wide_grant", "Tenant-wide delegated grant", Severity.medium, "cloud",
         frozenset({"grants"}),
         "Replace the all-principals consent with a grant scoped to the users who need it.",
         _IDENTITIES),
    Rule("auto_approve", "Self-approving agent", Severity.medium, "endpoint",
         frozenset({"agent_table"}),
         "Turn auto-approve off so a person approves what the agent runs."),
    # Members come from the agent table (device type) and from process signals
    # (servers running an agent runtime): evaluated when either was read.
    Rule("on_server", "Agent on a server", Severity.medium, "endpoint", frozenset(),
         "Confirm an AI agent belongs on this server, or remove it.",
         _ENDPOINT_SOURCES, needs_one_of=_ENDPOINT_SOURCES),
    Rule("idle_with_reach", "Idle agent with reach", Severity.medium, "cloud",
         frozenset({"sign_ins"}),
         "Disable or delete this agent if it is no longer used, or record why it is kept.",
         _REACH_READS | _IDENTITIES),
    Rule("disabled", "Disabled agent", Severity.info, "cloud", frozenset({"principals"}),
         "Delete the agent if it is not coming back.", _IDENTITIES),
)

_ORDER = (Severity.info, Severity.low, Severity.medium, Severity.high, Severity.critical)
_UNOWNED_KEYS = ("unowned_with_reach", "unowned")


def _items(record: AgentRecord) -> list[str]:
    return [i for i in record.reach.split("; ") if i]


def _has_reach(record: AgentRecord) -> bool:
    return any(i.startswith(_REACH_PREFIXES) for i in _items(record))


def _takes_over(record: AgentRecord) -> bool:
    for item in _items(record):
        kind, _, name = item.partition(":")
        if kind in ("role", "agent-user-role") and name in TAKEOVER_ROLES:
            return True
        if kind == "permission" and name in TAKEOVER_PERMISSIONS:
            return True
    return False


def _parse_time(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.strip())
    except ValueError:
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)


def _is_idle(record: AgentRecord, now: datetime) -> bool:
    created = _parse_time(record.created)
    if created is None:
        return False
    limit = timedelta(days=IDLE_DAYS)
    if now - created <= limit:
        return False
    if record.last_sign_in == "never":
        return True
    signed = _parse_time(record.last_sign_in)
    return signed is not None and now - signed > limit


def owner_state(record: AgentRecord, coverage: frozenset[str]) -> str:
    """"owned", "unowned", or "unknown" (owner unreadable, or sponsors not read)."""
    if record.owner == "unknown":
        return "unknown"
    if record.owner == "unowned":
        return "unowned" if "sponsors" in coverage else "unknown"
    return "owned"


def _is_server(record: AgentRecord) -> bool:
    return record.device_type.strip().lower() == "server"


def _holds(key: str, record: AgentRecord, now: datetime, state: str) -> bool:
    if key == "unowned_with_reach":
        return state != "owned" and _has_reach(record)
    if key == "unowned":
        return state != "owned"
    if key == "takeover":
        return _takes_over(record)
    if key == "tenant_wide_grant":
        return record.tenant_wide_grant == "true"
    if key == "idle_with_reach":
        return _has_reach(record) and _is_idle(record, now)
    if key == "disabled":
        return record.status == "disabled"
    if key == "auto_approve_on_server":
        return record.auto_approve == "true" and _is_server(record)
    if key == "auto_approve":
        return record.auto_approve == "true"
    if key == "on_server":
        return _is_server(record)
    return False


def evaluable(rule: Rule, coverage: frozenset[str]) -> bool:
    """Every read in ``needs`` succeeded, and one of ``needs_one_of`` if it names any."""
    return rule.needs <= coverage and (not rule.needs_one_of or bool(rule.needs_one_of & coverage))


def missing_for(rule: Rule, coverage: frozenset[str]) -> frozenset[str]:
    """The unread inputs that keep ``rule`` from being evaluated."""
    missing = rule.needs - coverage
    if rule.needs_one_of and not rule.needs_one_of & coverage:
        missing |= rule.needs_one_of
    return missing


def matched(record: AgentRecord, coverage: frozenset[str], now: datetime) -> list[Rule]:
    """The rules this record matches, in table order, skipping unread inputs."""
    cloud = record.kind == "cloud_agent"
    state = owner_state(record, coverage)
    out: list[Rule] = []
    for rule in RULES:
        if (rule.applies_to == "cloud") != cloud or not evaluable(rule, coverage):
            continue
        if not _holds(rule.key, record, now, state):
            continue
        if rule.key in _UNOWNED_KEYS and state == "unknown":
            lower = _ORDER[max(_ORDER.index(rule.severity) - 1, 0)]
            rule = replace(rule, severity=lower, title=rule.title + " (owner unknown)")
        out.append(rule)
    return out


def severity_of(record: AgentRecord, coverage: frozenset[str], now: datetime) -> Severity:
    found = matched(record, coverage, now)
    return max((r.severity for r in found), key=_ORDER.index, default=Severity.info)


def not_evaluated(coverage: frozenset[str]) -> list[Rule]:
    return [r for r in RULES if not evaluable(r, coverage)]


def incomplete(coverage: frozenset[str]) -> list[Rule]:
    """Evaluated rules whose member list may be short for want of a read."""
    return [r for r in RULES if evaluable(r, coverage) and not r.partial_without <= coverage]
