"""Cryptography exposure from Tenable's weak-cryptography plugin host lists.

Read-only. Seven fixed plugins, one request each; counts are of hosts seen within
`max_age_days`, taken from the whole list (never a page). `plugin_output` text is
never read into a finding.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from f0_sectools_core.paging import (
    MAX_LIMIT,
    clamp_limit,
    more_available_finding,
    summary_finding,
)
from f0_sectools_core.schema.findings import (
    Entity,
    EntityKind,
    Evidence,
    Finding,
    FindingType,
    Severity,
)

from .errors import map_tenable_error
from .tools import _sev, first_text

# (check name, plugin id, weak?) in table order.
_CHECKS: tuple[tuple[str, str, bool], ...] = (
    ("TLS 1.0 offered", "104743", True),
    ("TLS 1.1 offered", "157288", True),
    ("TLS 1.2 offered", "136318", False),
    ("TLS 1.3 offered", "138330", False),
    ("Certificate chain with an RSA key under 2048 bits", "69551", True),
    ("Certificate signed with a weak hash", "35291", True),
    ("SSH weak key-exchange algorithms", "153953", True),
)
_LIST_CAP = 5000
# clamp_limit's maximum is MAX_LIMIT; the default hint names filters this tool lacks.
_MORE_HINT = f"Raise limit (max {MAX_LIMIT}) for more rows; the counts are in the summary."
_TLS = (0, 1, 2, 3)
_WEAK = tuple(i for i, c in enumerate(_CHECKS) if c[2])


@dataclass
class _Seen:
    asset: dict[str, Any]
    last: datetime | None = None
    last_text: str = ""
    severity: int = 0


@dataclass
class _List:
    hosts: dict[str, _Seen] = field(default_factory=dict)
    read: bool = False
    cut: bool = False


def _parse(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=UTC)


def _severity(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    try:
        return max(0, min(4, int(float(value))))
    except (TypeError, ValueError, OverflowError):
        return 0


def _read_list(body: Any) -> _List:
    """A plugin's host list. A body that is not a dict with an `outputs` list is not read.

    The list is cut when the raw entries (every asset entry of every state, `fixed` too,
    before de-duplication) or the outputs reach the cap: Tenable's cap is on the list it
    returns, so over-reporting "cut" is the honest side.
    """
    outputs = body.get("outputs") if isinstance(body, dict) else None
    if not isinstance(outputs, list):
        return _List()
    out = _List(read=True)
    entries = 0
    for o in outputs:
        states = o.get("states") if isinstance(o, dict) else None
        for st in states if isinstance(states, list) else []:
            if not isinstance(st, dict):
                continue
            fixed = str(st.get("name")).strip().lower() == "fixed"
            results = st.get("results")
            for res in results if isinstance(results, list) else []:
                if not isinstance(res, dict):
                    continue
                sev = _severity(res.get("severity"))
                assets = res.get("assets")
                if not isinstance(assets, list):
                    continue
                entries += len(assets)
                for a in [] if fixed else assets:
                    if not isinstance(a, dict):
                        continue
                    hid = a.get("id") or a.get("uuid")
                    if not hid or not isinstance(hid, str):
                        continue
                    seen = out.hosts.setdefault(hid, _Seen(asset=a))
                    seen.severity = max(seen.severity, sev)
                    t = _parse(a.get("last_seen"))
                    if t is not None and (seen.last is None or t > seen.last):
                        seen.last, seen.last_text = t, str(a["last_seen"])
                        seen.asset = a
    out.cut = max(entries, len(outputs), len(out.hosts)) >= _LIST_CAP
    return out


def _name(seen: list[_Seen], hid: str) -> str:
    for s in seen:
        a = s.asset
        n = a.get("hostname")
        n = n if isinstance(n, str) and n else first_text(a.get("fqdn")) or first_text(
            a.get("ipv4"))
        if n:
            return n
    return hid


def _unavailable(lists: list[_List], idx: tuple[int, ...]) -> str:
    """'not computed: ...' when a list the count depends on is not read or cut, else ''."""
    for i in idx:
        if not lists[i].read:
            return f"not computed: the {_CHECKS[i][0]} list is not read"
        if lists[i].cut:
            return f"not computed: the {_CHECKS[i][0]} list is cut"
    return ""


async def get_cryptography_exposure(
    tio: Any, max_age_days: int = 30, limit: int = 25, now: datetime | None = None
) -> list[Finding]:
    limit = clamp_limit(limit)
    max_age_days = clamp_limit(max_age_days, default=30, maximum=365)
    now = now or datetime.now(UTC)
    if now.tzinfo is None:
        now = now.replace(tzinfo=UTC)
    max_age = timedelta(days=max_age_days)

    lists: list[_List] = []
    first_exc: Exception | None = None
    failures = 0
    for n, (_, plugin, _) in enumerate(_CHECKS):
        try:
            path = f"/workbenches/vulnerabilities/{plugin}/outputs"
            body = await tio.get(path)
        except Exception as e:
            if n == 0:
                mapped = map_tenable_error(e, "Tenable cryptography exposure")
                if mapped is not None:
                    return [mapped]
            first_exc = first_exc or e
            failures += 1
            lists.append(_List())
            continue
        lists.append(_read_list(body))
    # Seven failed requests raise; a body of the wrong shape is "not read", not an error.
    if failures == len(_CHECKS) and first_exc is not None:
        raise first_exc

    def fresh(i: int) -> dict[str, _Seen]:
        return {h: s for h, s in lists[i].hosts.items()
                if s.last is not None and now - s.last <= max_age}

    fresh_by = [fresh(i) for i in range(len(_CHECKS))]
    fresh_ids = {h for f in fresh_by for h in f}
    dated = {h for lst in lists for h, s in lst.hosts.items() if s.last is not None}
    every = {h for lst in lists for h in lst.hosts}

    def union(idx: tuple[int, ...]) -> set[str]:
        return {h for i in idx for h in fresh_by[i]}

    def counted(idx: tuple[int, ...], value: Any) -> str:
        return _unavailable(lists, idx) or str(value())

    tls_n = counted(_TLS, lambda: len(union(_TLS)))
    t12 = counted((2, 3), lambda: len(set(fresh_by[2]) - set(fresh_by[3])))
    weak_n = counted(_WEAK, lambda: len(union(_WEAK)))

    evidence: list[Evidence] = [Evidence(key="hosts_with_tls", value=tls_n)]
    for i, (name, _p, _w) in enumerate(_CHECKS, start=1):
        lst = lists[i - 1]
        if not lst.read:
            v = "not read"
        elif lst.cut:
            v = f"at least {len(fresh_by[i - 1])}"
        else:
            v = str(len(fresh_by[i - 1]))
        evidence.append(Evidence(key=f"check_{i}", value=f"{name}: {v}"))
    evidence += [
        Evidence(key="tls12_without_tls13", value=t12),
        Evidence(key="hosts_with_any_weak", value=weak_n),
        Evidence(key="stale_hosts_left_out", value=str(len(dated - fresh_ids))),
        Evidence(key="hosts_with_no_last_seen", value=str(len(every - dated))),
        Evidence(key="max_age_days", value=str(max_age_days)),
    ]
    unread = [c[0] for c, lst in zip(_CHECKS, lists, strict=True) if not lst.read]
    cut = [c[0] for c, lst in zip(_CHECKS, lists, strict=True) if lst.cut]
    if unread:
        evidence.append(Evidence(key="checks_not_read", value="; ".join(unread)))
    if cut:
        evidence.append(Evidence(key="lists_cut", value="; ".join(cut)))

    partial = sum(1 for lst in lists if not lst.read or lst.cut)
    if any(v.startswith("not computed") for v in (weak_n, t12, tls_n)):
        title = (f"Cryptography exposure: some counts not computed ({partial} of "
                 f"{len(_CHECKS)} lists not read or cut); see the evidence")
    else:
        title = (f"Cryptography exposure: {weak_n} hosts fail a weak-cryptography check; "
                 f"{t12} of {tls_n} TLS hosts offer TLS 1.2 without 1.3")
    out = [summary_finding("tenable", title, evidence)]

    weak_hosts = union(_WEAK)
    rows = []
    for hid in weak_hosts:
        checks = [i for i in _WEAK if hid in fresh_by[i]]
        sightings = [fresh_by[i][hid] for i in checks]
        rows.append((hid, checks, sightings, _name(sightings, hid)))
    rows.sort(key=lambda r: (-len(r[1]), r[3], r[0]))
    for hid, checks, sightings, name in rows[:limit]:
        if hid in fresh_by[3]:
            tls13 = "yes"
        else:
            tls13 = "no" if lists[3].read and not lists[3].cut else "not read"
        latest = max(sightings, key=lambda s: s.last or datetime.min.replace(tzinfo=UTC))
        severity: Severity = _sev(max(s.severity for s in sightings))
        out.append(Finding(
            source="tenable",
            finding_type=FindingType.misconfig,
            severity=severity,
            title=f"{name}: {len(checks)} weak-cryptography checks",
            entity=Entity(kind=EntityKind.host, id=hid, name=name),
            evidence=[
                Evidence(key="weak_checks", value="; ".join(_CHECKS[i][0] for i in checks)),
                Evidence(key="offers_tls13", value=tls13),
                Evidence(key="last_seen", value=latest.last_text),
            ],
            observed_at=latest.last_text or None,
        ))
    if len(rows) > limit:
        known = not unread and not cut
        out.append(more_available_finding(
            "tenable", shown=limit, total=len(rows) if known else None, hint=_MORE_HINT))
    return out
