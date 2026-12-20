# Cryptography inventory: design

Date: 2026-12-19. Status: draft for the operator's approval.

## Intent

A small local model should be able to answer "what cryptography do we run, and how
far is it from post-quantum?" from the two platforms that already hold the
evidence: Microsoft Defender (certificates on devices, installed cryptographic
libraries, operating-system builds) and Tenable (TLS versions and weak keys seen on
the network).

The question was answered once by hand on 2026-12-07, with custom KQL through
`run_hunting_query` and a direct Tenable client call. That run showed what the
tools cannot do today:

1. Every Defender query was raw KQL. A small model does not write it reliably, and
   the repository's rule is that a tool must not need a long free-text argument.
2. Certificate counts mislead unless they are split by self-signed against issued:
   trust-list roots are most of the table.
3. OpenSSL has to be counted per device, and its old copies traced to the product
   that ships them, or the number is a count of files.
4. Tenable cannot compare two host lists ("offers TLS 1.2 and not 1.3"),
   `list_vulnerability_assets` shows at most 100 hosts, and old sightings inflate
   every count unless `last_seen` is checked.

The Entra work of the same day measured the principle: when the tool computes the
number, both deciding models report it right in ten runs of ten; a page of rows
gives a different number.

## Goals

- Two read tools that return the inventory as counts computed over everything the
  platform holds, each followed by one bounded page of rows.
- One portable skill that calls them and reports the counts with their limits.
- A classification that is fixed in code, deterministic and sourced: nothing the
  model has to judge.
- The same measurements as the Entra tools: routing against neutral tools, and an
  answer scenario whose facts the rows alone cannot give.

## Non-goals

- A readiness verdict, score or percentage. The tools count; the operator judges.
- A section in the persona posture reports. It can follow once the tools exist.
- Libraries other than OpenSSL (Java runtimes, .NET, BoringSSL, GnuTLS, NSS).
- Cryptography the two platforms do not see: inside applications and source code,
  cloud key services, network gear and hosts no scan reaches, VPN and SSH
  configuration beyond what a Tenable plugin reports.
- Any change to a device, certificate or policy. Both tools are reads.
- Intune or Sentinel as sources. (Defender's vulnerability-management tables are
  not ingested into Sentinel.)

## Anti-goals

The work has failed, even if every test passes, when:

- a count reads as "all our cryptography" when it is what two platforms see;
- a certificate count is dominated by trust-list roots without saying so;
- a Tenable count includes hosts last seen months ago without saying so;
- the model has to write, complete or edit a query;
- a count sits under an evidence key built from a platform name (the redaction
  defect of 2026-12-19: names go in values, under numbered keys).

## Constraints

- All of CLAUDE.md's Critical Rules. In particular: flat scalar arguments, short
  closed enums, bounded output, findings schema, redaction at the boundary, no
  safety logic in a server.
- The tool surface is the same in local and cloud mode.
- No figure, host name or account name from a real tenant in the repository; all
  fixture data is invented.
- Every query is a fixed string in the server. No text from the model reaches KQL.
- The Defender server has eight tools today; the target is about eight. See the
  routing rule under Measurement.

## Approaches

**A. Skill only.** The KQL lives in the skill's reference files and the model
pastes it into `run_hunting_query`. Nothing to build in the servers. Rejected: it
is the hand run again, it fails gap 1 on a small model, and it cannot do gap 4 at
all.

**B. One tool per platform, then a thin skill.** Chosen by the operator on
2026-12-19. Each tool owns its platform's queries and arithmetic; the skill is a
few calls and a paragraph of limits. Cost: Defender goes to nine tools, Tenable to
eight.

**C. New categories on Defender's `hunt`.** No new Defender tool. Rejected as the
first choice: `hunt` is described as a search of events over a time window, and an
inventory is state. It stays the fallback if B costs routing (see Measurement).

**A separate cryptography server reading both platforms** was ruled out: one
server would load two platforms' credentials, against per-platform isolation.

## The Defender tool

`get_cryptography_inventory(view, limit=25)` in `defender-mcp`.

- `view`: one of `certificates`, `libraries`, `platforms`. Required.
- `limit`: rows after the summary, 1 to 100, default 25.

Each call returns a summary finding first, then at most `limit` rows, then a note
when more rows exist. Each view runs two fixed queries through the advanced
hunting endpoint the server already uses (`ThreatHunting.Read.All`, already
required): one that summarises, one that lists.

### `view="certificates"`

Source: `DeviceTvmCertificateInfo` (a preview table; `KeySize` and
`ExpirationDate` are strings and are converted in the query).

A certificate is **self-signed** when its subject equals its issuer, otherwise
**issued**. Counts are of distinct certificates (by thumbprint) unless they say
records or devices.

Summary evidence:

- `devices_reporting`, `certificate_records`, `distinct_certificates`
- `self_signed`, `issued`
- of the issued: `issued_weak` (an MD2/MD4/MD5 signature, or an RSA key under
  2048 bits), `issued_sha1`, `issued_expired`, `issued_valid_past_2030`,
  `issued_valid_past_2035`
- of the self-signed: `self_signed_weak`, `self_signed_sha1`
- `post_quantum_signatures`: certificates whose signature algorithm names ML-DSA
  or SLH-DSA (expected to be zero; it is the number that will move)
- `algorithm_1` … `algorithm_5`: the commonest signature algorithm and key size
  among issued certificates, as "name size: count"

The 2030 and 2035 lines are NIST's transition dates for today's public-key
algorithms (NIST IR 8547: deprecated after 2030, disallowed after 2035). The
evidence names the year, not a judgement.

Rows: one per issuer of issued certificates, most certificates first, with the
issuer's distinct certificates, devices, weak, SHA-1 and valid-past-2030 counts.

### `view="libraries"`

Source: `DeviceTvmSoftwareInventory` for the per-device count,
`DeviceTvmSoftwareEvidenceBeta` for where old copies sit.

OpenSSL versions fall in three classes, fixed in code: **1.x and older** (out of
support; no TLS 1.3 hybrid groups), **3.0 to 3.4** (current; no post-quantum
groups), **3.5 and later** (ML-KEM hybrid groups available). A device counts once
per class it has a copy in.

Summary evidence: `devices_with_openssl`, `devices_with_1x`,
`devices_with_3_0_to_3_4`, `devices_with_3_5_or_later`, `devices_only_3_5_or_later`,
and `platform_1` … `platform_5` as "OS platform: devices with OpenSSL, of them
with 1.x".

Rows: one per product folder that holds a 1.x copy, most devices first, with
devices and files. The folder is the first one or two path segments under the
program directories, so the row names the product that ships the copy.

### `view="platforms"`

Source: `DeviceInfo`, the latest record per device in the last seven days.

Windows builds fall in three classes, fixed in code and taken from Microsoft's
documentation: **no TLS 1.3** (Windows 10, Windows Server 2019 and earlier),
**TLS 1.3, no hybrid groups** (Windows 11 before 24H2, Windows Server 2022),
**hybrid-capable** (Windows 11 24H2 and later, Windows Server 2025; the groups are
off by default and need a cumulative update the inventory does not check). Every
other operating system is **not classified**: what it can negotiate depends on its
libraries.

Summary evidence: `devices_seen`, `no_tls13`, `tls13_no_hybrid`, `hybrid_capable`,
`not_classified`, and the same four counted again for internet-facing devices
(`internet_facing_no_tls13`, …).

Rows: one per operating system and build, most devices first, with its class,
devices and internet-facing devices.

### Failure and partial results

- A permission, throttling or service error is the standard mapped finding.
- A table the tenant does not have (the certificate table is a preview and depends
  on Defender Vulnerability Management) is a finding that says which table is
  missing and what it would have shown. It is not "none found".
- When the summary query succeeds and the list query fails, the summary is
  returned with `rows=not read`.
- Advanced hunting returns at most a bounded result; the list queries ask for the
  top rows only, and the summary queries return one row.

## The Tenable tool

`get_cryptography_exposure(max_age_days=30, limit=25)` in `tenable-mcp`.

- `max_age_days`: a host counts only when Tenable last saw it within this many
  days, 1 to 365, default 30.
- `limit`: rows after the summary, 1 to 100, default 25.

A fixed table of checks, each a Tenable plugin whose host list the tool reads in
full (the per-plugin outputs endpoint the server already reads):

| Check | Plugin | Counts as weak |
|---|---|---|
| TLS 1.0 offered | 104743 | yes |
| TLS 1.1 offered | 157288 | yes |
| TLS 1.2 offered | 136318 | no |
| TLS 1.3 offered | 138330 | no |
| Certificate chain with an RSA key under 2048 bits | 69551 | yes |
| Certificate signed with a weak hash | 35291 | yes |
| SSH weak key-exchange algorithms | 153953 | yes |

Summary evidence:

- `hosts_with_tls`: fresh hosts on any of the four TLS lists
- `check_1` … `check_7`: "check name: fresh hosts"
- `tls12_without_tls13`: fresh hosts on the 1.2 list and not on the 1.3 list (the
  hosts that cannot negotiate a post-quantum key exchange whatever else changes)
- `hosts_with_any_weak`
- `stale_hosts_left_out` and `hosts_with_no_last_seen` (counted, never dropped
  silently), and `max_age_days`
- `checks_not_read`, when a plugin's list could not be read; the counts that
  depend on it say "not read"

Rows: one per fresh host with at least one weak check, most weak checks first,
naming the checks it fails and when it was last seen.

Seven requests a call, one after another.

## The skill

`skills/cross-platform/cryptography-inventory/SKILL.md`. Four calls: the three
Defender views, then the Tenable exposure. It reports each summary's counts, names
the classes as the tools name them, and ends with what the inventory does not see
(the Non-goals list, in the operator's words). It gives no verdict. Counts come
from summaries, never from rows; a "not read" is reported as not read.

The opencode symlink, the generated skill catalog and the CISO-questions row for
post-quantum readiness are updated with it.

## Measurement

As for the Entra tools, on the two deciding local models:

- **Routing**, three runs a task over the combined tool list, in three conditions:
  without the two tools, with them, with neutral tools in their places. New tasks
  for each tool and confusers on both sides (a plugin's affected hosts; a hunt for
  a process; expiring certificates as an incident question).
- **Rule for the ninth Defender tool:** if the other Defender tasks score worse
  with the new tool than with a neutral one, the Defender half moves to approach C
  before merge.
- **Answers**, ten runs a cell, one scenario over an invented payload, with facts
  the rows cannot give (issued certificates that are weak; devices with an OpenSSL
  1.x copy; hosts offering TLS 1.2 without 1.3). A fact under 80% right or over
  10% wrong on either model goes to the operator before merge.

## Live check

One read-only run against the operator's tenant, on a fresh go-ahead, with a smoke
script that prints shapes only (no title, name or figure), for each view and for
the Tenable tool. It must confirm: the three Defender tables answer; the string
columns convert; the per-plugin lists are complete and carry `last_seen`.

## Left to the builder

- The exact KQL, starting from the hand run's queries (kept outside the
  repository; their results are tenant data and stay there).
- How the query helper is shared with `run_hunting_query` without changing that
  tool's output.
- Entity kinds for rows that are not a host (an issuer, a product folder, a
  build).
- Sample findings, eval tasks, README and changelog wording, generated docs.

## Calls made here that the operator may reverse

1. No verdict or score.
2. One Defender tool with three views, not three tools and not one call that
   returns everything.
3. Year lines at 2030 and 2035, from NIST IR 8547.
4. OpenSSL only.
5. A host is fresh within 30 days by default.
6. The skill sits under `cross-platform/` and is named `cryptography-inventory`.
7. The fallback to approach C is decided by the routing measurement, not by taste.
