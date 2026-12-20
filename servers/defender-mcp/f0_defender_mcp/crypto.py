# ruff: noqa: E501
"""Cryptography inventory from Defender device data (read-only).

The query texts are fixed strings; `view` selects among them and `limit` is a
clamped integer used only in Python, so no text from the model reaches a query.
Grouping is done in the query, rules (weak, SHA-1, short key) are applied here.
"""
from __future__ import annotations

from typing import Any

from f0_sectools_core.auth.graph import GraphClient, GraphError
from f0_sectools_core.graph_errors import map_graph_error
from f0_sectools_core.paging import clamp_limit, more_available_finding, summary_finding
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


async def _certificates(gc: GraphClient, limit: int) -> list[Finding]:
    try:
        groups = await _groups(gc, "cert_groups")
    except GraphError as e:
        finding = map_graph_error(
            e, "defender", "ThreatHunting.Read.All", "cryptography inventory")
        if finding:
            return [finding]
        if e.status == 400:
            return [Finding(
                source="defender",
                finding_type=FindingType.posture,
                severity=Severity.info,
                title="Defender cryptography inventory: the certificates view could not be read",
                recommended_action=RecommendedAction(summary=(
                    f"The view needs the table {_TABLES['certificates']}, which comes with "
                    "Defender Vulnerability Management. This is not \"none found\". "
                    f"{e.message}"
                )),
            )]
        raise
    try:
        totals = await _groups(gc, "cert_totals")
    except GraphError:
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

    findings = [summary_finding(
        "defender",
        f"Certificates on Windows devices: {n(weak[False])} of {n(issued)} issued "
        f"certificates are weak; {n(past_2030)} stay valid past 2030",
        evidence,
    )]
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
        findings.append(more_available_finding("defender", shown=limit, total=len(ordered)))
    return findings


async def get_cryptography_inventory(
    gc: GraphClient, view: str, limit: int = 25
) -> list[Finding]:
    view = (view or "").strip().lower()
    if view == "certificates":
        return await _certificates(gc, clamp_limit(limit))
    return [_bad_arg("view", view, ("certificates",))]
