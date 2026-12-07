"""The four agent tools: pure functions from an inventory snapshot to findings.

No I/O and no clock: ``now`` is passed in and every finding is stamped with the
snapshot's collection time.

A failed read is never shown as an empty or exact result: a list whose source
was not read says so, a count whose input was partly missing says "at least",
and an agent's evidence says "not read" or "unknown" for what was not looked up.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Set as AbstractSet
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
from .rules import (
    RULES,
    Rule,
    evaluable,
    incomplete,
    matched,
    missing_for,
    owner_state,
    severity_of,
)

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
# subset rule -> the plain title of its parent
_SUBSET_OF = {"unowned_with_reach": "Unowned agent",
              "auto_approve_on_server": "Self-approving agent"}
# parent rule -> (its subset rule, evidence key for the subset count, title phrase)
_SUBSET_KEY_OF = {"unowned": ("unowned_with_reach", "with_reach", "with reach"),
                  "auto_approve": ("auto_approve_on_server", "on_server", "on a server")}
_UNOWNED = ("unowned_with_reach", "unowned")
# risk value of a list -> the subset rule whose members must come first in it
_PARENT_OF = {"unowned": "unowned_with_reach", "auto_approve": "auto_approve_on_server"}

# The reads a list's rows come from. Without one, the list may be short.
_ENDPOINT_TABLE = frozenset({"agent_table"})
_PROCESS = frozenset({"process_signals"})
_CLOUD_BASE = frozenset({"principals", "agent_identities"})
# The inventory itself (not its enrichment) comes from these.
_INVENTORY_READS = _ENDPOINT_TABLE | _PROCESS | _CLOUD_BASE

_ENDPOINT_HINT = "Narrow with risk (or kind), or raise limit (max 100)."
_CLOUD_HINT = "Narrow with risk, or raise limit (max 100)."

# A register note that means nothing to a model; the script's register keeps it.
_HIDDEN_NOTES = frozenset({"created date shown"})

_LABEL = {
    "agent_table": "Defender agent table", "process_signals": "process signals",
    "principals": "service principals", "agent_identities": "agent identities",
    "roles": "directory roles", "app_permissions": "application permissions",
    "owners": "owners", "sponsors": "sponsors", "grants": "delegated grants",
    "agent_users": "agent user accounts", "sign_ins": "sign-in activity",
}


def _labels(reads: AbstractSet[str]) -> str:
    return ", ".join(_LABEL.get(r, r) for r in READS if r in reads)


def _ordered(reads: AbstractSet[str]) -> list[str]:
    return [r for r in READS if r in reads]


def _causes_text(snap: Snapshot, reads: AbstractSet[str]) -> str:
    """"<label>: <cause>" for each unread input, in read order."""
    return ", ".join(f"{_LABEL[r]}: {snap.cause(r)}" for r in _ordered(reads))


_RETRY = ("Retry in a few minutes, when the server collects a new snapshot; "
          "if it keeps failing, check the platform's health.")
_NOT_ATTEMPTED = ("Not attempted because the read it depends on failed; "
                  "it is retried with that read.")


def _unread_action(snap: Snapshot, reads: AbstractSet[str]) -> RecommendedAction:
    """What to do about unread inputs, by cause: grant only for a denial."""
    denied = [r for r in _ordered(reads) if snap.cause(r) == "denied" and r != "sponsors"]
    errors = [r for r in _ordered(reads) if snap.cause(r).startswith("error")]
    skipped = [r for r in _ordered(reads) if snap.cause(r) == "not_attempted"]
    parts = []
    if denied:
        perms = list(dict.fromkeys(READ_PERMISSION[r] for r in denied))
        parts.append("Grant the application permission " + ", ".join(f"'{p}'" for p in perms)
                     + f" (admin consent) to read {_labels(set(denied))}.")
    if errors:
        parts.append(f"{_labels(set(errors))} temporarily unavailable. {_RETRY}")
    if skipped:
        parts.append(f"{_labels(set(skipped))}: {_NOT_ATTEMPTED}")
    if "sponsors" in reads:
        parts.append("Sponsors need a write-capable permission this server does not request.")
    return RecommendedAction(summary=" ".join(parts), confidence="high")


def _unread_evidence(snap: Snapshot, reads: AbstractSet[str]) -> list[tuple[str, str]]:
    return [("not_read", _causes_text(snap, reads))] if reads else []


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


def _read_value(values: list[str], read: str, snap: Snapshot, cap: int) -> str:
    """The capped values, or "not read" when there are none because the read failed."""
    if not values and read not in snap.coverage:
        return "not read"
    return _capped(values, cap)


def _owner(r: AgentRecord, snap: Snapshot) -> str:
    if owner_state(r, snap.coverage) != "unknown":
        return r.owner
    # Two causes: an unreadable owner, or no owner with sponsors unread.
    return "unknown (sponsors not read)" if r.owner == "unowned" else "unknown"


def _entra_note(snap: Snapshot) -> str:
    """For a cloud agent known only to Defender: what the Entra reads could say."""
    if "principals" not in snap.coverage:
        return "Entra not read"
    if "agent_identities" not in snap.coverage:
        return ("no Entra identity found among agent-tagged service principals; "
                "agent identities not read")
    return "no Entra identity found"


def _notes(r: AgentRecord, snap: Snapshot) -> str:
    parts = [p for p in r.notes.split("; ") if p and p not in _HIDDEN_NOTES]
    if _is_cloud(r) and r.source != "entra":
        parts.append(_entra_note(snap))
    return "; ".join(parts)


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
    entra = r.source == "entra"
    tools = _items(r, "mcp")
    if cloud and entra:
        sign_in = {"": "not read", "never": "never signed in"}.get(r.last_sign_in, r.last_sign_in)
        evidence = [
            ("platform", r.platform), ("owner", _owner(r, snap)), ("status", r.status),
            ("roles", _read_value(_items(r, "role", "agent-user-role"), "roles", snap, cap)),
            ("permissions", _read_value(_items(r, "permission"), "app_permissions", snap, cap)),
            ("delegated", _read_value(_items(r, "delegated"), "grants", snap, cap)),
            ("last_sign_in", sign_in), ("created", r.created or "unknown")]
    elif cloud:
        # Known to Defender only: nothing in Entra was looked up for it.
        evidence = [
            ("platform", r.platform), ("owner", _owner(r, snap)), ("status", r.status),
            ("roles", "unknown"), ("permissions", "unknown"), ("delegated", "unknown"),
            ("last_sign_in", "unknown"), ("created", r.created or "unknown")]
    else:
        # A process signal is a command-line match: it says nothing of tool servers.
        servers = "unknown" if r.source == "endpoint_process" else _capped(tools, cap)
        evidence = [
            ("agent_kind", r.kind), ("owner", _owner(r, snap)), ("device", r.device or "unknown"),
            ("device_type", r.device_type or "unknown"), ("auto_approve", r.auto_approve),
            ("tool_servers", servers), ("last_seen", r.last_seen or "unknown")]
    if tools and cloud:
        evidence.append(("tool_servers", _capped(tools, cap)))
    notes = _notes(r, snap)
    if notes:
        evidence.append(("notes", notes))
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
        entity=Entity(kind=EntityKind.service_principal if entra else EntityKind.app,
                      id=r.agent_id, name=r.product or None))


def _caveat(rule: Rule, snap: Snapshot) -> str:
    return _labels(rule.partial_without - snap.coverage)


def _not_evaluated(rule: Rule, snap: Snapshot) -> Finding:
    missing = missing_for(rule, snap.coverage)
    return _finding(snap, f"{rule.title}: not evaluated, {_labels(missing)} not read",
                    evidence=_unread_evidence(snap, missing),
                    action=_unread_action(snap, missing))


def _list(snap: Snapshot, now: datetime, records: list[AgentRecord], limit: int,
          label: str, rule: Rule | None, base: frozenset[str], hint: str) -> list[Finding]:
    """One page of ``records``, plus one finding when a read they come from is missing.

    ``base`` names the reads this list's rows come from. When one is missing an
    empty list is "No agents to list", never "No agents matched".
    """
    n = clamp_limit(limit)
    if rule is not None and not evaluable(rule, snap.coverage):
        return [_not_evaluated(rule, snap)]
    out = [_agent_finding(r, snap, now, LIST_CAP) for r in records[:n]]
    if len(records) > n:
        more = more_available_finding(SOURCE, shown=n, total=len(records), hint=hint)
        more.observed_at = snap.collected_at
        out.append(more)
    base_missing = base - snap.coverage
    short = rule.partial_without - snap.coverage if rule is not None else frozenset()
    unread = base_missing | short
    evidence = _unread_evidence(snap, unread)
    action = _unread_action(snap, unread) if unread else None
    if not records and base_missing:
        out.append(_finding(snap, f"No agents to list: {_labels(unread)} not read",
                            evidence=evidence, action=action))
    elif not records:
        out.append(_finding(snap, f"No agents matched {label}"
                            + (f"; {_labels(short)} not read, so this may be short"
                               if short else ""), evidence=evidence, action=action))
    elif unread:
        out.append(_finding(snap, f"This list may be short: {_labels(unread)} not read",
                            evidence=evidence, action=action))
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
    # Process signals only ever give automation rows, with no tool servers or approval flag.
    base = _ENDPOINT_TABLE
    if kind in ("all", "automation") and risk in ("any", "on_server"):
        base = base | _PROCESS
    return _list(snap, now, _sorted(pool, snap, now, _PARENT_OF.get(risk, "")), limit,
                 f"kind={kind}, risk={risk}", rule, base, _ENDPOINT_HINT)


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
    # Cloud agents known only to Defender come from its table; they can only be
    # listed in full or as owner unknown.
    base = _CLOUD_BASE | (_ENDPOINT_TABLE if risk in ("any", "unowned") else frozenset())
    return _list(snap, now, _sorted(pool, snap, now, _PARENT_OF.get(risk, "")), limit,
                 f"risk={risk}", rule, base, _CLOUD_HINT)


def get_agent(snap: Snapshot, now: datetime, agent_id: str) -> list[Finding]:
    """One agent with its complete reach, by the id a list printed.

    The id is never sent to a platform, so membership in the snapshot is the
    only check: surrounding whitespace and letter case are ignored. ``_ID`` only
    decides whether the input is safe to echo in the not-found title.
    """
    if not isinstance(agent_id, str):
        return _guidance(snap, "Not an agent id",
                         "Pass the id exactly as a list printed it.")
    wanted = agent_id.strip().casefold()
    for r in snap.records:
        if wanted and r.agent_id.casefold() == wanted:
            return [_agent_finding(r, snap, now, DETAIL_CAP)]
    shown = f"id {agent_id}" if _ID.fullmatch(agent_id) else "that id"
    return [_finding(snap, f"No agent with {shown} in the current snapshot",
                     action=RecommendedAction(
                         summary="List the agents again and use an id from the result.",
                         confidence="high"))]


def _inventory(snap: Snapshot) -> Finding:
    recs = snap.records
    read, missing = frozenset(snap.coverage), frozenset(READS) - snap.coverage
    endpoint = [r for r in recs if not _is_cloud(r)]
    cloud_ids = {r.agent_id.lower() for r in recs if _is_cloud(r) and r.agent_id}
    cloud_tools = sum(1 for r in recs if _is_cloud(r) and _items(r, "mcp"))
    evidence = [
        ("agents", str(len(recs))),
        ("by_kind", ", ".join(f"{k}={v}" for k, v in sorted(Counter(r.kind for r in recs).items()))
         or "none"),
        ("by_source", ", ".join(f"{k}={v}" for k, v in sorted(
            Counter(r.source for r in recs).items())) or "none"),
        # endpoint agents only: the number list_endpoint_agents(risk="has_tool_servers") lists
        ("with_tool_servers", str(sum(1 for r in endpoint if _items(r, "mcp"))))]
    if cloud_tools:
        evidence.append(("cloud_with_tool_servers", str(cloud_tools)))
    evidence += [
        # an endpoint agent with its own Entra identity is listed by both list tools
        ("in_both_lists", str(sum(1 for r in endpoint
                                  if r.entra_agent_id and r.entra_agent_id.lower() in cloud_ids))),
        ("collected_at", snap.collected_at),
        ("read", _labels(read) or "nothing"), ("not_read", _labels(missing) or "none")]
    if recs:
        n = len(recs)
        return _finding(snap, f"{n} agent{'' if n == 1 else 's'} in the inventory",
                        evidence=evidence)
    title = "No agents found"
    gap = _INVENTORY_READS & missing
    if gap:
        title += f" in the reads that succeeded; {_labels(gap)} not read, so this is not "
        title += "proof the tenant has none"
    return _finding(snap, title, evidence=evidence)


def _rule_finding(rule: Rule, snap: Snapshot, now: datetime) -> Finding | None:
    members = _members(snap, rule.key, now)
    count = len(members)
    partial = rule.partial_without - snap.coverage if rule in incomplete(snap.coverage) else set()
    short = _labels(partial)
    if not count and not short:
        return None
    # Each member's own variant of the rule: an unknown owner lowers it (P3).
    variants = [next(x for x in matched(m, snap.coverage, now) if x.key == rule.key)
                for m in members]
    lowered = sum(1 for v in variants if v.title != rule.title)
    tool, risk = _LIST_OF[rule.key]
    evidence = [("count", str(count)), ("list_call", f'{tool}(risk="{risk}")')]
    sub = 0
    sub_short = ""
    if rule.key in _SUBSET:
        evidence.append(("subset_of", _SUBSET_OF[rule.key]))
        evidence.append(("members", "the first rows of that list; they sort first by severity"))
    if rule.key in _SUBSET_KEY_OF:
        sub_rule, sub_key, _ = _SUBSET_KEY_OF[rule.key]
        sub = len(_members(snap, sub_rule, now))
        # The subset list can be short while its parent is complete; the value says so.
        if any(r.key == sub_rule for r in incomplete(snap.coverage)):
            sub_short = "at least "
        evidence.insert(2, (sub_key, f"{sub_short}{sub}"))
    if rule.key in _UNOWNED:
        evidence.append(("owner_unknown", str(lowered)))
    if rule.key == "on_server":
        evidence.append(("from_process_signals",
                         str(sum(1 for m in members if m.source == "endpoint_process"))))
    if short:
        evidence.append(("not_read", _causes_text(snap, partial)))
    if not count:
        return _finding(snap, f"{rule.title}: none found; {short} not read", evidence=evidence)
    severity = max((v.severity for v in variants), key=_SEV.index)
    title = variants[0].title if lowered == count else rule.title
    atleast = "at least " if short else ""
    if sub and rule.key in _SUBSET_KEY_OF:
        count_text = f"{atleast}{count}, {sub_short}{sub} of them {_SUBSET_KEY_OF[rule.key][2]}"
    else:
        count_text = f"{atleast}{count}"
    return _finding(
        snap, f"{title}: {count_text}", kind=FindingType.risk, severity=severity,
        evidence=evidence, action=RecommendedAction(summary=rule.action))


def _sponsors_finding(snap: Snapshot) -> Finding:
    return _finding(snap, "Sponsors not read", evidence=[
        ("why", "listing an agent's sponsors needs a write-capable permission "
                "this server does not request"),
        ("effect", "an agent with no owner is reported as owner unknown, not as unowned")])


def _unread_findings(snap: Snapshot) -> list[Finding]:
    """One finding per missing permission (a denial), per other cause, and for sponsors."""
    missing = [r for r in READS if r not in snap.coverage and r != "sponsors"]
    denied: dict[str, list[str]] = {}
    by_cause: dict[str, list[str]] = {}
    for read in missing:
        cause = snap.cause(read)
        if cause == "denied":
            denied.setdefault(READ_PERMISSION[read], []).append(read)
        else:
            by_cause.setdefault(cause, []).append(read)
    out = [Finding.permission_missing(SOURCE, perm, _labels(set(reads))).model_copy(
               update={"observed_at": snap.collected_at}) for perm, reads in denied.items()]
    for cause, reads in by_cause.items():
        labels = _labels(set(reads))
        out.append(_finding(
            snap, f"{labels} not read: {cause} — temporarily unavailable",
            evidence=[("not_read", labels), ("cause", cause)],
            action=RecommendedAction(
                summary=_NOT_ATTEMPTED if cause == "not_attempted" else _RETRY,
                confidence="high")))
    if "sponsors" not in snap.coverage:
        out.append(_sponsors_finding(snap))
    return out


def get_agent_summary(snap: Snapshot, now: datetime) -> list[Finding]:
    """Inventory counts, then one finding per risk rule: count and the list call that shows it."""
    out = [_inventory(snap)]
    for rule in RULES:
        if not evaluable(rule, snap.coverage):
            out.append(_not_evaluated(rule, snap))
        elif (f := _rule_finding(rule, snap, now)) is not None:
            out.append(f)
    return out + _unread_findings(snap)
