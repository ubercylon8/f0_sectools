"""The four agent tools: pure functions from an inventory snapshot to findings.

No I/O and no clock: ``now`` is passed in and every finding is stamped with the
snapshot's collection time.
"""
from __future__ import annotations

import re
from collections import Counter
from datetime import datetime

from f0_sectools_core.paging import clamp_limit, more_available_finding
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Severity,
)

from .inventory import READ_PERMISSION, READS, Snapshot
from .records import AgentRecord
from .rules import RULES, Rule, incomplete, matched, not_evaluated, owner_state, severity_of

ENDPOINT_KINDS = ("all", "coding_agent", "chat_app", "model_runner", "automation", "other")
ENDPOINT_RISKS = ("any", "auto_approve", "on_server", "has_tool_servers")
CLOUD_RISKS = ("any", "unowned", "privileged", "tenant_wide_grant", "idle", "disabled")

SOURCE = "agents"
LIST_CAP, DETAIL_CAP = 5, 50
_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_SEV = ("info", "low", "medium", "high", "critical")

# risk value -> rule key
_CLOUD_RULE = {"unowned": "unowned", "privileged": "takeover",
               "tenant_wide_grant": "tenant_wide_grant", "idle": "idle_with_reach",
               "disabled": "disabled"}
_ENDPOINT_RULE = {"auto_approve": "auto_approve", "on_server": "on_server"}
# rule key -> (tool, risk value) of the list that shows it; subset rules name their parent
_LIST_OF = {
    "unowned_with_reach": ("list_cloud_agents", "unowned"),
    "auto_approve_on_server": ("list_endpoint_agents", "auto_approve"),
    **{k: ("list_cloud_agents", r) for r, k in _CLOUD_RULE.items()},
    **{k: ("list_endpoint_agents", r) for r, k in _ENDPOINT_RULE.items()},
}
_SUBSET = ("unowned_with_reach", "auto_approve_on_server")
# risk value of a list -> the subset rule whose members must come first in it
_PARENT_OF = {"unowned": "unowned_with_reach", "auto_approve": "auto_approve_on_server"}

_LABEL = {
    "agent_table": "Defender agent table", "process_signals": "process signals",
    "principals": "service principals", "agent_identities": "agent identities",
    "roles": "directory roles", "app_permissions": "application permissions",
    "owners": "owners", "sponsors": "sponsors", "grants": "delegated grants",
    "agent_users": "agent user accounts", "sign_ins": "sign-in activity",
}


def _labels(reads: frozenset[str] | set[str]) -> str:
    return ", ".join(_LABEL.get(r, r) for r in READS if r in reads)


def _finding(snap: Snapshot, title: str, *, kind: FindingType = FindingType.posture,
             severity: Severity = Severity.info, evidence: list[tuple[str, str]] | None = None,
             action: RecommendedAction | None = None, entity: Entity | None = None) -> Finding:
    return Finding(
        source=SOURCE, finding_type=kind, severity=severity, title=title, entity=entity,
        evidence=[Evidence(key=k, value=v) for k, v in evidence or []],
        recommended_action=action, observed_at=snap.collected_at)


def _guidance(snap: Snapshot, title: str, summary: str) -> list[Finding]:
    return [_finding(snap, title, action=RecommendedAction(summary=summary, confidence="high"))]


def _is_cloud(r: AgentRecord) -> bool:
    return r.kind == "cloud_agent"


def _items(r: AgentRecord, *prefixes: str) -> list[str]:
    out = []
    for item in (i for i in r.reach.split("; ") if i):
        head, _, name = item.partition(":")
        if head in prefixes:
            out.append(name if head != "agent-user-role" else f"{name} (agent user)")
    return out


def _capped(values: list[str], cap: int) -> str:
    if not values:
        return "none"
    shown = ", ".join(values[:cap])
    return shown + (f", +{len(values) - cap} more" if len(values) > cap else "")


def _owner(r: AgentRecord, snap: Snapshot) -> str:
    if owner_state(r, snap.coverage) != "unknown":
        return r.owner
    # Two causes: an unreadable owner, or no owner with sponsors unread.
    return "unknown (sponsors not read)" if r.owner == "unowned" else "unknown"


def _rule_keys(r: AgentRecord, snap: Snapshot, now: datetime) -> set[str]:
    return {x.key for x in matched(r, snap.coverage, now)}


def _sorted(records: list[AgentRecord], snap: Snapshot, now: datetime,
            first: str = "") -> list[AgentRecord]:
    """Severity, then members of rule ``first`` (a subset rule), then newest."""
    by_seen = sorted(records, key=lambda r: r.last_seen, reverse=True)
    return sorted(by_seen, reverse=True, key=lambda r: (
        _SEV.index(severity_of(r, snap.coverage, now)),
        bool(first) and first in _rule_keys(r, snap, now)))


def _members(snap: Snapshot, key: str, now: datetime) -> list[AgentRecord]:
    return _sorted([r for r in snap.records if key in _rule_keys(r, snap, now)], snap, now)


def _agent_finding(r: AgentRecord, snap: Snapshot, now: datetime, cap: int) -> Finding:
    found = matched(r, snap.coverage, now)
    top = max(found, key=lambda x: _SEV.index(x.severity), default=None)
    cloud = _is_cloud(r)
    tools = _items(r, "mcp")
    if cloud:
        sign_in = {"": "not read", "never": "never signed in"}.get(r.last_sign_in, r.last_sign_in)
        evidence = [
            ("platform", r.platform), ("owner", _owner(r, snap)), ("status", r.status),
            ("roles", _capped(_items(r, "role", "agent-user-role"), cap)),
            ("permissions", _capped(_items(r, "permission"), cap)),
            ("delegated", _capped(_items(r, "delegated"), cap)),
            ("last_sign_in", sign_in), ("created", r.created or "unknown")]
    else:
        evidence = [
            ("agent_kind", r.kind), ("owner", _owner(r, snap)), ("device", r.device or "unknown"),
            ("device_type", r.device_type or "unknown"), ("auto_approve", r.auto_approve),
            ("tool_servers", _capped(tools, cap)), ("last_seen", r.last_seen or "unknown")]
    if tools and cloud:
        evidence.append(("tool_servers", _capped(tools, cap)))
    if r.notes:
        evidence.append(("notes", r.notes))
    process = r.source == "endpoint_process"
    action = None
    if top or process:
        action = RecommendedAction(
            summary=top.action if top else "Verify this process before acting.",
            confidence="low" if process else "medium")
    title = f"{r.product or r.agent_id}: {top.title}" if top else (r.product or r.agent_id)
    return _finding(
        snap, title, kind=FindingType.risk if top else FindingType.posture,
        severity=severity_of(r, snap.coverage, now), evidence=evidence, action=action,
        entity=Entity(kind=EntityKind.service_principal if cloud else EntityKind.app,
                      id=r.agent_id, name=r.product or None))


def _caveat(rule: Rule, snap: Snapshot) -> str:
    return _labels(rule.partial_without - snap.coverage)


def _list(snap: Snapshot, now: datetime, records: list[AgentRecord], limit: int,
          label: str, rule: Rule | None) -> list[Finding]:
    n = clamp_limit(limit)
    if rule is not None and rule in not_evaluated(snap.coverage):
        return [_finding(snap, f"{rule.title}: not evaluated, "
                         f"{_labels(rule.needs - snap.coverage)} not read")]
    out = [_agent_finding(r, snap, now, LIST_CAP) for r in records[:n]]
    if len(records) > n:
        more = more_available_finding(SOURCE, shown=n, total=len(records))
        more.observed_at = snap.collected_at
        out.append(more)
    short = _caveat(rule, snap) if rule is not None and rule in incomplete(snap.coverage) else ""
    if not records:
        out.append(_finding(snap, f"No agents matched {label}"
                            + (f"; {short} not read, so this may be short" if short else "")))
    elif short:
        out.append(_finding(snap, f"This list may be short: {short} not read"))
    return out


def list_endpoint_agents(snap: Snapshot, now: datetime, kind: str = "all",
                         risk: str = "any", limit: int = 25) -> list[Finding]:
    """Agents found on endpoints, highest severity first."""
    if kind not in ENDPOINT_KINDS or risk not in ENDPOINT_RISKS:
        return _guidance(snap, f"Unknown kind {kind!r} or risk {risk!r}",
                         f"kind is one of {', '.join(ENDPOINT_KINDS)}; "
                         f"risk is one of {', '.join(ENDPOINT_RISKS)}.")
    pool = [r for r in snap.records if not _is_cloud(r) and kind in ("all", r.kind)]
    rule = None
    if risk == "has_tool_servers":
        pool = [r for r in pool if _items(r, "mcp")]
    elif risk != "any":
        key = _ENDPOINT_RULE[risk]
        rule = next(x for x in RULES if x.key == key)
        pool = [r for r in pool if key in _rule_keys(r, snap, now)]
    return _list(snap, now, _sorted(pool, snap, now, _PARENT_OF.get(risk, "")), limit,
                 f"kind={kind}, risk={risk}", rule)


def list_cloud_agents(snap: Snapshot, now: datetime, risk: str = "any",
                      limit: int = 25) -> list[Finding]:
    """Entra agent identities and agent-tagged service principals, highest severity first."""
    if risk not in CLOUD_RISKS:
        return _guidance(snap, f"Unknown risk {risk!r}",
                         f"risk is one of {', '.join(CLOUD_RISKS)}.")
    pool = [r for r in snap.records if _is_cloud(r)]
    rule = None
    if risk != "any":
        key = _CLOUD_RULE[risk]
        rule = next(x for x in RULES if x.key == key)
        pool = [r for r in pool if key in _rule_keys(r, snap, now)]
    return _list(snap, now, _sorted(pool, snap, now, _PARENT_OF.get(risk, "")), limit,
                 f"risk={risk}", rule)


def get_agent(snap: Snapshot, now: datetime, agent_id: str) -> list[Finding]:
    """One agent with its complete reach, by the id a list printed."""
    if not isinstance(agent_id, str) or not _ID.match(agent_id):
        return _guidance(snap, "Not an agent id",
                         "Pass the id exactly as a list printed it: letters, digits and hyphens.")
    for r in snap.records:
        if r.agent_id == agent_id:
            return [_agent_finding(r, snap, now, DETAIL_CAP)]
    return [_finding(snap, f"No agent with id {agent_id} in the current snapshot",
                     action=RecommendedAction(
                         summary="List the agents again and use an id from the result.",
                         confidence="high"))]


def _inventory(snap: Snapshot) -> Finding:
    recs = snap.records
    read, missing = frozenset(snap.coverage), frozenset(READS) - snap.coverage
    evidence = [
        ("agents", str(len(recs))),
        ("by_kind", ", ".join(f"{k}={v}" for k, v in sorted(Counter(r.kind for r in recs).items()))
         or "none"),
        ("by_source", ", ".join(f"{k}={v}" for k, v in sorted(
            Counter(r.source for r in recs).items())) or "none"),
        ("with_tool_servers", str(sum(1 for r in recs if _items(r, "mcp")))),
        ("collected_at", snap.collected_at),
        ("read", _labels(read) or "nothing"), ("not_read", _labels(missing) or "none")]
    if recs:
        return _finding(snap, f"{len(recs)} agents in the inventory", evidence=evidence)
    title = "No agents found"
    if missing:
        title += f" in the reads that succeeded; {_labels(missing)} not read, so this is not "
        title += "proof the tenant has none"
    return _finding(snap, title, evidence=evidence)


def _rule_finding(rule: Rule, snap: Snapshot, now: datetime) -> Finding | None:
    count = len(_members(snap, rule.key, now))
    short = _caveat(rule, snap) if rule in incomplete(snap.coverage) else ""
    if not count and not short:
        return None
    tool, risk = _LIST_OF[rule.key]
    evidence = [("count", str(count)), ("list_call", f'{tool}(risk="{risk}")')]
    if rule.key in _SUBSET:
        evidence.append(("members", "the first rows of that list; they sort first by severity"))
    if short:
        evidence.append(("not_read", short))
    if not count:
        return _finding(snap, f"{rule.title}: none found; {short} not read", evidence=evidence)
    atleast = "at least " if short else ""
    return _finding(
        snap, f"{rule.title}: {atleast}{count}", kind=FindingType.risk, severity=rule.severity,
        evidence=evidence, action=RecommendedAction(summary=rule.action))


def get_agent_summary(snap: Snapshot, now: datetime) -> list[Finding]:
    """Inventory counts, then one finding per risk rule: count and the list call that shows it."""
    out = [_inventory(snap)]
    skipped = {r.key for r in not_evaluated(snap.coverage)}
    for rule in RULES:
        if rule.key in skipped:
            out.append(_finding(snap, f"{rule.title}: not evaluated, "
                                f"{_labels(rule.needs - snap.coverage)} not read"))
        elif (f := _rule_finding(rule, snap, now)) is not None:
            out.append(f)
    for read in READS:
        if read not in snap.coverage:
            out.append(Finding.permission_missing(
                SOURCE, READ_PERMISSION[read], _LABEL[read]).model_copy(
                    update={"observed_at": snap.collected_at}))
    return out
