# ruff: noqa: E501
"""Cryptography inventory from Defender device data (read-only).

The query texts are fixed strings; `view` selects among them and `limit` is a
clamped integer used only in Python, so no text from the model reaches a query.
Grouping is done in the query, rules (weak, SHA-1, short key) are applied here.
"""
from __future__ import annotations

import re
from typing import Any

import httpx
from f0_sectools_core.auth.graph import GraphClient, GraphError
from f0_sectools_core.graph_errors import map_graph_error
from f0_sectools_core.paging import (
    MAX_LIMIT,
    clamp_limit,
    more_available_finding,
    summary_finding,
)
from f0_sectools_core.schema.findings import (
    Evidence,
    Finding,
    FindingType,
    RecommendedAction,
    Severity,
)

from .tools import _bad_arg

_BOUND = 5000
_VIEWS = ("certificates", "libraries", "platforms")
_TABLES = {
    "certificates": "DeviceTvmCertificateInfo",
    "libraries": "DeviceTvmSoftwareInventory",
    "platforms": "DeviceInfo",
}
_NOT_READ = "not read"
# clamp_limit's maximum is MAX_LIMIT; the default hint names filters this tool lacks.
_MORE_HINT = f"Raise limit (max {MAX_LIMIT}) for more rows; the counts are in the summary."
# A failure of a view's second query: the summary from the first is kept.
_SECOND_FAILED = (GraphError, httpx.HTTPError)
_MESSAGE_MAX = 300
_NONE_REPORTS = {
    "certificates": "Certificates on Windows devices: no device reports certificates to "
                    "Defender Vulnerability Management; this is not \"none found\"",
    "libraries": "OpenSSL copies: no device reports OpenSSL in the software inventory; "
                 "this is not \"none found\"",
    "platforms": "Operating systems: no device reported in the last seven days; "
                 "this is not \"none found\"",
}

_QUERIES: dict[str, str] = {
    "cert_groups": r"""DeviceTvmCertificateInfo
| where not(Path contains @"\Disallowed\")
| extend Self = isnotempty(tostring(IssuedTo)) and tostring(IssuedTo) == tostring(IssuedBy),
         Alg = tolower(tostring(SignatureAlgorithm)), Size = toint(KeySize), Exp = todatetime(ExpirationDate)
| extend Issuer = iff(Self, "", coalesce(tostring(IssuedBy.CommonName), tostring(IssuedBy.Organization), "issuer not named")),
         Window = case(isnull(Exp), "unknown", Exp < now(), "expired", Exp < datetime(2031-01-01), "to_2030",
                       Exp < datetime(2036-01-01), "2031_2035", "past_2035")
| summarize Self = take_any(Self), Alg = take_any(Alg), Size = take_any(Size), Issuer = take_any(Issuer), Window = take_any(Window) by Thumbprint
| summarize Certificates = count() by Self, Alg, Size, Issuer, Window
| top 5000 by Certificates desc""",
    "cert_totals": r"""let recs = DeviceTvmCertificateInfo | extend Disallowed = Path contains @"\Disallowed\";
let totals = recs
| summarize Devices = dcount(DeviceId, 4), Records = countif(not(Disallowed)), DisallowedRecords = countif(Disallowed)
| extend Kind = "totals", Issuer = "";
let issuers = recs
| where not(Disallowed)
| where not(isnotempty(tostring(IssuedTo)) and tostring(IssuedTo) == tostring(IssuedBy))
| extend Issuer = coalesce(tostring(IssuedBy.CommonName), tostring(IssuedBy.Organization), "issuer not named")
| summarize Devices = dcount(DeviceId, 4) by Issuer
| top 5000 by Devices desc
| extend Kind = "issuer";
union totals, issuers""",
    "openssl_sets": r"""DeviceTvmSoftwareInventory
| where SoftwareName in~ ("openssl", "openssl_for_linux")
| summarize Versions = make_set(SoftwareVersion, 20), OSPlatform = take_any(OSPlatform) by DeviceId
| extend VersionSet = strcat_array(array_sort_asc(Versions), "|")
| summarize Devices = count() by OSPlatform, VersionSet
| top 5000 by Devices desc""",
    "openssl_files": r"""let files = DeviceTvmSoftwareEvidenceBeta
| where SoftwareName in~ ("openssl", "openssl_for_linux")
| where toint(extract(@"^(\d+)\.", 1, replace_regex(SoftwareVersion, @"^\d+:", ""))) < 3
| mv-expand p = DiskPaths
| extend F = tolower(tostring(p))
| where isnotempty(F)
| extend Folder = case(
    F matches regex @"^[a-z]:\\(program files( \(x86\))?|programdata)\\",
        extract(@"^[a-z]:\\((?:program files(?: \(x86\))?|programdata)\\[^\\]+(?:\\[^\\]+)?)", 1, F),
    F matches regex @"^[a-z]:\\users\\[^\\]+\\appdata\\(local|roaming)\\",
        strcat("user profile/", extract(@"^[a-z]:\\users\\[^\\]+\\appdata\\(?:local|roaming)\\([^\\]+(?:\\[^\\]+)?)", 1, F)),
    F matches regex @"^[a-z]:\\users\\[^\\]+\\",
        strcat("user profile/", extract(@"^[a-z]:\\users\\[^\\]+\\([^\\]+)", 1, F)),
    F matches regex @"^[a-z]:\\windows\\", extract(@"^[a-z]:\\(windows\\[^\\]+)", 1, F),
    F matches regex @"^[a-z]:\\", extract(@"^[a-z]:\\([^\\]+(?:\\[^\\]+)?)", 1, F),
    "path not classified");
let folders = files | summarize Devices = dcount(DeviceId, 4), Files = count() by Folder | top 5000 by Devices desc | extend Kind = "folder";
let located = files | summarize Devices = dcount(DeviceId, 4) | extend Kind = "located", Folder = "", Files = 0;
union folders, located""",
    "platform_builds": r"""DeviceInfo
| where Timestamp > ago(7d)
| summarize arg_max(Timestamp, OSPlatform, OSBuild, IsInternetFacing) by DeviceId
| summarize Devices = count(), InternetFacing = countif(IsInternetFacing == true) by OSPlatform, Build = tostring(OSBuild)
| top 5000 by Devices desc""",
}


def _count(n: int, cut: bool) -> str:
    return f"at least {n}" if cut else str(n)


def _cert_flags(alg: str, size: int | None) -> tuple[bool, bool, bool, bool]:
    """Weak hash, SHA-1, short key, post-quantum signature. A null or 0 size is never short."""
    a = (alg or "").lower()
    short = size is not None and 1 <= size <= 2047 and size not in (256, 384, 521)
    pq = any(m in a for m in ("mldsa", "ml-dsa", "slhdsa", "slh-dsa"))
    return a.startswith("md"), a.startswith("sha1"), short, pq


def _int(value: Any) -> int | None:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return None


def _bool(value: Any) -> bool:
    return value is True or value == 1 or str(value).strip().lower() in ("true", "1")


async def _groups(gc: GraphClient, name: str) -> list[dict[str, Any]]:
    resp = await gc.post("/security/runHuntingQuery", {"Query": _QUERIES[name]})
    rows = resp.get("results") or []
    return [r for r in rows if isinstance(r, dict)]


def _ev(key: str, value: str) -> Evidence:
    return Evidence(key=key, value=value)


_NEEDS = {
    "certificates": ("the certificate table needs the Defender Vulnerability Management add-on "
                     "or standalone plan, or Defender for Servers Plan 2"),
    "libraries": ("the software inventory is in the core plan and needs no "
                  "Vulnerability Management add-on"),
    "platforms": "the device table comes with Microsoft Defender for Endpoint",
}


def _bounded(message: str) -> str:
    return message if len(message) <= _MESSAGE_MAX else message[:_MESSAGE_MAX] + "\u2026"


def _unreadable(e: GraphError, view: str) -> list[Finding]:
    """A permission or table problem on a view's first query, as a finding; anything else is raised."""
    finding = map_graph_error(
        e, "defender", "ThreatHunting.Read.All", "cryptography inventory")
    if finding:
        return [finding]
    if e.status == 400:
        return [Finding(
            source="defender",
            finding_type=FindingType.posture,
            severity=Severity.info,
            title=f"Defender cryptography inventory: the {view} view could not be read",
            recommended_action=RecommendedAction(summary=(
                f"The query on {_TABLES[view]} was rejected. The usual cause is that the "
                f"table is not available with the tenant's licence: {_NEEDS[view]}. "
                "This is not \"none found\". "
                f"Platform message: {_bounded(e.message)}"
            )),
        )]
    raise e


async def _certificates(gc: GraphClient, limit: int) -> list[Finding]:
    try:
        groups = await _groups(gc, "cert_groups")
    except GraphError as e:
        return _unreadable(e, "certificates")
    try:
        totals = await _groups(gc, "cert_totals")
    except _SECOND_FAILED:
        totals = None
    cut = len(groups) >= _BOUND

    def n(v: int) -> str:
        return _count(v, cut)

    distinct = self_signed = issued = no_size = 0
    weak = {True: 0, False: 0}
    sha1 = {True: 0, False: 0}
    expired = past_2030 = past_2035 = pq_total = 0
    algs: dict[tuple[str, int | None], int] = {}
    issuers: dict[str, dict[str, int]] = {}
    for g in groups:
        c = _int(g.get("Certificates")) or 0
        is_self = _bool(g.get("Self"))
        alg = str(g.get("Alg") or "").lower()
        size = _int(g.get("Size"))
        window = str(g.get("Window") or "")
        hash_weak, is_sha1, short, pq = _cert_flags(alg, size)
        distinct += c
        if not size:
            no_size += c
        if pq:
            pq_total += c
        sha1[is_self] += c if is_sha1 else 0
        weak[is_self] += c if (hash_weak or short) else 0
        if is_self:
            self_signed += c
            continue
        issued += c
        expired += c if window == "expired" else 0
        past_2030 += c if window in ("2031_2035", "past_2035") else 0
        past_2035 += c if window == "past_2035" else 0
        key = (alg, size or None)
        algs[key] = algs.get(key, 0) + c
        name = str(g.get("Issuer") or "") or "issuer not named"
        row = issuers.setdefault(name, {"certs": 0, "weak": 0, "sha1": 0, "p2030": 0})
        row["certs"] += c
        row["weak"] += c if (hash_weak or short) else 0
        row["sha1"] += c if is_sha1 else 0
        row["p2030"] += c if window in ("2031_2035", "past_2035") else 0

    total_row: dict[str, Any] = {}
    issuer_devices: dict[str, str] = {}
    if totals is not None:
        for r in totals:
            if r.get("Kind") == "totals":
                total_row = r
            elif r.get("Kind") == "issuer":
                d = _int(r.get("Devices"))
                if d is not None:
                    issuer_devices[str(r.get("Issuer") or "")] = str(d)

    def total(field: str) -> str:
        v = _int(total_row.get(field)) if total_row else None
        return _NOT_READ if v is None else str(v)

    top = sorted(algs.items(), key=lambda kv: (-kv[1], kv[0][0], kv[0][1] or 0))[:5]
    evidence = [
        _ev("scope", "local-machine certificate stores of Windows devices that report to "
            "Defender Vulnerability Management; the Disallowed store is left out"),
        _ev("devices_reporting", total("Devices")),
        _ev("certificate_records", total("Records")),
        _ev("disallowed_store_records", total("DisallowedRecords")),
        _ev("distinct_certificates", n(distinct)),
        _ev("self_signed", n(self_signed)),
        _ev("issued", n(issued)),
        _ev("key_size_not_reported", n(no_size)),
        _ev("issued_weak", n(weak[False])),
        _ev("issued_sha1", n(sha1[False])),
        _ev("issued_expired", n(expired)),
        _ev("issued_valid_past_2030", n(past_2030)),
        _ev("issued_valid_past_2035", n(past_2035)),
        _ev("self_signed_weak", n(weak[True])),
        _ev("self_signed_sha1", n(sha1[True])),
        _ev("post_quantum_signatures", n(pq_total)),
    ]
    for i in range(5):
        if i < len(top):
            (alg, size), c = top[i]
            label = f"{alg} {size}" if size else f"{alg} (size not reported)"
            evidence.append(_ev(f"algorithm_{i + 1}", f"{label}: {n(c)}"))
        else:
            evidence.append(_ev(f"algorithm_{i + 1}", "none"))
    evidence.append(_ev("groups_complete", "no" if cut else "yes"))

    title = _NONE_REPORTS["certificates"] if distinct == 0 else (
        f"Certificates on Windows devices: {n(weak[False])} of {n(issued)} issued "
        f"certificates are weak; {n(past_2030)} stay valid past 2030")
    findings = [summary_finding("defender", title, evidence)]
    ordered = sorted(issuers.items(), key=lambda kv: (-kv[1]["certs"], kv[0]))
    for name, r in ordered[:limit]:
        findings.append(Finding(
            source="defender",
            finding_type=FindingType.posture,
            severity=Severity.info,
            title=f"Issuer: {name}",
            evidence=[
                _ev("issuer", name),
                _ev("certificates", n(r["certs"])),
                _ev("devices", issuer_devices.get(name, _NOT_READ)),
                _ev("weak", n(r["weak"])),
                _ev("sha1", n(r["sha1"])),
                _ev("valid_past_2030", n(r["p2030"])),
            ],
        ))
    if len(ordered) > limit:
        findings.append(more_available_finding(
            "defender", shown=limit, total=len(ordered), hint=_MORE_HINT))
    return findings


_OLD, _MID, _PQ, _UNREAD = "old", "mid", "pq", "unread"


def _openssl_class(version: str) -> str:
    """old (1.x or earlier), mid (3.0 to 3.4), pq (3.5 or later) or unread."""
    m = re.match(r"^(\d+)\.(\d+)", re.sub(r"^\d+:", "", (version or "").strip()))
    if not m:
        return _UNREAD
    major, minor = int(m.group(1)), int(m.group(2))
    if major < 3:
        return _OLD
    if major > 3 or minor >= 5:
        return _PQ
    return _MID


_NO_TLS13 = frozenset({
    "windows10", "windows10wvd", "windowsserver2016", "windowsserver2019", "windows7",
    "windows8", "windows8.1", "windowsserver2008", "windowsserver2008r2",
    "windowsserver2012", "windowsserver2012r2",
})
_LABELS = {
    "no_tls13": "no TLS 1.3",
    "tls13_no_hybrid": "TLS 1.3, no hybrid groups",
    "hybrid_capable": "hybrid-capable",
    "not_classified": "not classified",
}


def _platform_class(os_platform: str, build: str) -> str:
    name = (os_platform or "").strip().lower()
    if name in _NO_TLS13:
        return "no_tls13"
    if name == "windowsserver2022":
        return "tls13_no_hybrid"
    if name == "windowsserver2025":
        return "hybrid_capable"
    if name in ("windows11", "windows11wvd"):
        b = _int(build)
        if not b or b < 1:
            return "not_classified"
        return "hybrid_capable" if b >= 26100 else "tls13_no_hybrid"
    return "not_classified"


# A profile root (Users, Documents and Settings, home) as a whole segment, one or more
# separators, then the account-name segment. A profile redirected elsewhere is not seen.
_PROFILE = re.compile(
    r"(?:^|(?<=[\\/:]))(?:users|documents and settings|home)[\\/]+[^\\/]+(?:[\\/]+|$)",
    re.IGNORECASE)


def _safe_folder(folder: str) -> str:
    """A folder text that never carries an account name from a user-profile path."""
    value = (folder or "").strip()
    if not value:
        return "path not classified"
    m = _PROFILE.search(value)
    if not m:
        return value
    rest = value[m.end():]
    while (m := _PROFILE.search(rest)):
        rest = rest[m.end():]
    return "user profile/" + rest


def _posture(title: str, evidence: list[Evidence]) -> Finding:
    return Finding(
        source="defender",
        finding_type=FindingType.posture,
        severity=Severity.info,
        title=title,
        evidence=evidence,
    )


def _s(value: Any) -> str:
    return "" if value is None else str(value)


async def _libraries(gc: GraphClient, limit: int) -> list[Finding]:
    try:
        sets = await _groups(gc, "openssl_sets")
    except GraphError as e:
        return _unreadable(e, "libraries")
    try:
        files: list[dict[str, Any]] | None = await _groups(gc, "openssl_files")
    except _SECOND_FAILED:
        files = None
    cut = len(sets) >= _BOUND

    def n(v: int) -> str:
        return _count(v, cut)

    total = old = mid = pq = only_pq = unread = 0
    by_platform: dict[str, list[int]] = {}
    for r in sets:
        d = _int(r.get("Devices")) or 0
        classes = {_openssl_class(v) for v in _s(r.get("VersionSet")).split("|")}
        total += d
        old += d if _OLD in classes else 0
        mid += d if _MID in classes else 0
        pq += d if _PQ in classes else 0
        only_pq += d if classes == {_PQ} else 0
        unread += d if _UNREAD in classes else 0
        p = by_platform.setdefault(_s(r.get("OSPlatform")) or "platform not reported", [0, 0])
        p[0] += d
        p[1] += d if _OLD in classes else 0

    located = _NOT_READ
    folders: dict[str, list[Any]] = {}
    files_cut = False
    if files is not None:
        folder_rows = [r for r in files if r.get("Kind") == "folder"]
        files_cut = len(folder_rows) >= _BOUND
        for r in files:
            if r.get("Kind") == "located":
                v = _int(r.get("Devices"))
                located = _NOT_READ if v is None else str(v)
        for r in folder_rows:
            name = _safe_folder(_s(r.get("Folder")))
            d = _int(r.get("Devices")) or 0
            f = _int(r.get("Files")) or 0
            if name in folders:
                cur = folders[name]
                cur[0], cur[1], cur[2] = max(cur[0], d), cur[1] + f, True
            else:
                folders[name] = [d, f, False]

    top = sorted(by_platform.items(), key=lambda kv: (-kv[1][0], kv[0]))[:5]
    evidence = [
        _ev("devices_with_openssl", n(total)),
        _ev("devices_with_1x", n(old)),
        _ev("devices_with_3_0_to_3_4", n(mid)),
        _ev("devices_with_3_5_or_later", n(pq)),
        _ev("devices_only_3_5_or_later", n(only_pq)),
        _ev("devices_with_unread_version", n(unread)),
        _ev("devices_with_1x_located", located),
    ]
    for i in range(5):
        if i < len(top):
            name, (devs, with_old) = top[i]
            evidence.append(_ev(
                f"platform_{i + 1}", f"{name}: {n(devs)} with OpenSSL, {n(with_old)} of them with 1.x"))
        else:
            evidence.append(_ev(f"platform_{i + 1}", "none"))
    evidence.append(_ev("sets_complete", "no" if cut else "yes"))

    title = _NONE_REPORTS["libraries"] if total == 0 else (
        f"OpenSSL: {n(old)} of {n(total)} devices hold a 1.x copy; {n(only_pq)} hold only 3.5 or later")
    findings = [summary_finding("defender", title, evidence)]
    ordered = sorted(folders.items(), key=lambda kv: (-kv[1][0], kv[0]))
    for name, (devs, nfiles, merged) in ordered[:limit]:
        shown = f"at least {devs}" if (merged or files_cut) else str(devs)
        findings.append(_posture(f"OpenSSL 1.x copy in: {name}", [
            _ev("folder", name),
            _ev("devices", shown),
            _ev("files", _count(nfiles, files_cut)),
        ]))
    if len(ordered) > limit:
        findings.append(more_available_finding(
            "defender", shown=limit, total=len(ordered), hint=_MORE_HINT))
    return findings


async def _platforms(gc: GraphClient, limit: int) -> list[Finding]:
    try:
        rows = await _groups(gc, "platform_builds")
    except GraphError as e:
        return _unreadable(e, "platforms")
    cut = len(rows) >= _BOUND

    def n(v: int) -> str:
        return _count(v, cut)

    seen = 0
    devices = {k: 0 for k in _LABELS}
    facing = {k: 0 for k in _LABELS}
    built: list[tuple[int, str, str, str, int]] = []
    for r in rows:
        d = _int(r.get("Devices")) or 0
        f = _int(r.get("InternetFacing")) or 0
        plat, build = _s(r.get("OSPlatform")), _s(r.get("Build")).strip()
        cls = _platform_class(plat, build)
        seen += d
        devices[cls] += d
        facing[cls] += f
        built.append((d, plat, build, cls, f))

    evidence = [
        _ev("scope", "built-in Windows TLS by operating-system build; the latest record per "
            "device in the last seven days; applications that ship their own TLS library are "
            "not covered"),
        _ev("devices_seen", n(seen)),
    ]
    evidence += [_ev(k, n(devices[k])) for k in _LABELS]
    evidence += [_ev(f"internet_facing_{k}", n(facing[k])) for k in _LABELS]
    evidence.append(_ev(
        "hybrid_note",
        "hybrid groups are off by default and need a cumulative update this inventory does not check"))
    evidence.append(_ev("builds_complete", "no" if cut else "yes"))

    title = _NONE_REPORTS["platforms"] if seen == 0 else (
        f"Operating systems: {n(devices['no_tls13'])} of {n(seen)} devices run a Windows build "
        f"whose built-in TLS has no TLS 1.3; {n(devices['hybrid_capable'])} run a build that "
        "supports hybrid key exchange once it is turned on")
    findings = [summary_finding("defender", title, evidence)]
    built.sort(key=lambda t: (-t[0], t[1], t[2]))
    for d, plat, build, cls, f in built[:limit]:
        label = _LABELS[cls]
        findings.append(_posture(f"{plat} build {build or 'not reported'}: {label}", [
            _ev("platform", plat),
            _ev("build", build),
            _ev("class", label),
            _ev("devices", _count(d, cut)),
            _ev("internet_facing", _count(f, cut)),
        ]))
    if len(built) > limit:
        findings.append(more_available_finding(
            "defender", shown=limit, total=len(built), hint=_MORE_HINT))
    return findings


async def get_cryptography_inventory(
    gc: GraphClient, view: str, limit: int = 25
) -> list[Finding]:
    view = (view or "").strip().lower()
    if view not in _VIEWS:
        return [_bad_arg("view", view, _VIEWS)]
    n = clamp_limit(limit)
    if view == "certificates":
        return await _certificates(gc, n)
    if view == "libraries":
        return await _libraries(gc, n)
    return await _platforms(gc, n)
