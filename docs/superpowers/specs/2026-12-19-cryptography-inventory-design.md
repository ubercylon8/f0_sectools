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

## What already exists in the Microsoft ecosystem

Checked on 2026-12-19 against Microsoft's documentation and security blog.

- **Microsoft's stated position** (security blog, 16 April 2026, "Building your
  cryptographic inventory"): cryptography posture management "is not a single
  product". It names four domains (code, storage, network, runtime) and the
  products that hold signals for each: Defender Vulnerability Management
  (certificates on devices, cryptographic libraries), Defender for Endpoint
  network protection (encrypted sessions), Defender for Cloud (exposed keys,
  repositories), Azure Key Vault (keys and certificates held in Azure), Azure
  Firewall and Network Watcher (encrypted traffic), GitHub Advanced Security with
  CodeQL (algorithms in source code), and Sentinel to bring them together. For
  more, it points to partner products (Keyfactor, Forescout, Entrust, ISARA).
- **Announced on 18 December 2026:** in early 2027 Microsoft will add "secure
  cryptography and PQC Readiness Initiatives" to Security Exposure Management,
  bringing those signals into one cryptographic inventory, with a roadmap update
  due in late January 2027. Nothing is available yet and no API is described.
- **Licensing and reach of what this design reads.** The certificate inventory
  (and its `DeviceTvmCertificateInfo` table, a preview) needs the Defender
  Vulnerability Management add-on or standalone plan, or Defender for Servers
  Plan 2. It holds only certificates in the local-machine store of Windows
  devices. The software inventory is in the core plan.
- **Other Microsoft sources not used here:** Defender External Attack Surface
  Management (certificates on internet-facing sites, a separate paid product),
  Intune's device query (certificates of one device at a time), Key Vault.

What this means for the design:

- Nothing available today gives a model one answer; the hand run of 2026-12-07 is
  still the state of the art for this operator. The design stands.
- Microsoft's own inventory will overlap the Defender half within months and will
  not cover Tenable. The Defender tool is therefore kept small and replaceable:
  three views, no growth into Key Vault, external sites or source code. When the
  Exposure Management initiative ships with a way to read it, the Defender half is
  reviewed against it.
- The skill names coverage in Microsoft's four domains: this inventory covers
  storage (certificates on Windows devices), runtime (OpenSSL, operating-system
  builds) and network (what Tenable scans); it does not cover code.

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
when more rows exist. Each view runs at most two fixed queries through the
advanced hunting endpoint the server already uses (`ThreatHunting.Read.All`,
already required).

**The queries only filter and group; the rules live in the server's code.** A
query returns groups (certificates by signature algorithm, key size, issuer and
expiry window; devices by the set of OpenSSL versions they hold; devices by
operating system and build). The code decides what is weak, which version class
a string belongs to and which Windows class a build belongs to, and adds the
groups up. A rule in a query cannot be tested without a tenant; a rule in code is
pinned by a contract test. A query that returns as many groups as its bound
(5,000) is treated as cut, and every count from it reads "at least N".

### `view="certificates"`

Source: `DeviceTvmCertificateInfo` (a preview table; the documentation gives
`KeySize` and `ExpirationDate` as strings, the probe found a number and a date, so
the query converts both and works either way). It needs the
vulnerability-management add-on and holds only the local-machine store of Windows
devices; the summary says so in one evidence line (`scope`).

A certificate is **self-signed** when its subject equals its issuer (the two
dynamic columns compared as text, as the hand run did), otherwise **issued**. A
certificate with no subject is issued. Counts are of distinct certificates (by
thumbprint) unless they say records or devices.

**The Disallowed store is left out.** The probe found the table holds every
local-machine store, among them `Disallowed`: certificates Windows has been told
never to trust, many of them old and weak by design. Counting them as weak
certificates in use would be the inflation the anti-goals name. They are counted
once, on their own line (`disallowed_store_records`), and take no part in any
other count.

Summary evidence:

- `scope`, `devices_reporting`, `certificate_records`, `distinct_certificates`,
  `disallowed_store_records`
- `self_signed`, `issued`, `key_size_not_reported`
- of the issued: `issued_weak` (an MD2/MD4/MD5 signature, or a short RSA key), `issued_sha1`, `issued_expired`, `issued_valid_past_2030`,
  `issued_valid_past_2035`
- of the self-signed: `self_signed_weak`, `self_signed_sha1`
- `post_quantum_signatures`: certificates whose signature algorithm names ML-DSA
  or SLH-DSA (expected to be zero; it is the number that will move)
- `algorithm_1` … `algorithm_5`: the commonest signature algorithm and key size
  among issued certificates, as "name size: count"

**A short key.** The table has a key size and no key-algorithm column, and the
signature algorithm describes the issuer's key. The probe found that
elliptic-curve certificates carry a key size of 0, not 256 or 384, so a bare
"under 2048" would count every one of them as weak. The hand run already left
size 0 out; this keeps that and gives those certificates a line of their own.
The rule: a key is short when its size is from 1 to 2047 and is not one of the
elliptic-curve sizes 256, 384 and 521 (kept out in case another tenant reports
them). A size of 0 is "not reported" and is counted on its own line,
`key_size_not_reported`, never as weak.

Signature algorithm names seen by the probe, all lower-cased by the query:
`md2rsa`, `md5rsa`, `sha1dsa`, `sha1rsa`, `sha256rsa`, `sha384rsa`, `sha512rsa`,
`sha256ecdsa`, `sha384ecdsa`. Weak hash: the name starts with `md`. SHA-1: the
name starts with `sha1`. Weak and SHA-1 are separate marks: a SHA-1 certificate
with a short key is counted in both. Key sizes seen: 0, 512, 1024, 1536, 2048, 3072, 4096,
8192, 16384.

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
groups), **3.5 and later** (ML-KEM hybrid groups available; the probe found 4.x
in use, which belongs here). A device counts once per class it has a copy in.

The probe found Linux package versions with an epoch in front (`1:3.5.x-…`,
`1:1.1.1k-…`). The query drops a leading `digits:` before it reads the major and
minor numbers. The hand run did not, and read a `1:1.1.1k` package as current. A
version that cannot be read is counted in `devices_with_unread_version`, in no
class.

Summary evidence: `devices_with_openssl`, `devices_with_1x`,
`devices_with_3_0_to_3_4`, `devices_with_3_5_or_later`, `devices_only_3_5_or_later`,
`devices_with_unread_version`, `devices_with_1x_located`, and `platform_1` …
`platform_5` as "OS platform: devices with OpenSSL, of them with 1.x".

Rows: one per product folder that holds a 1.x copy, most devices first, with
devices and files. The probe found disk paths on Windows only; a Linux package
has none and gets no row. `devices_with_1x_located` is the number of devices
whose 1.x copy has a file path, so the reader can see how many of
`devices_with_1x` the rows cover. The folder:

- under Program Files, Program Files (x86) or ProgramData: that directory and the
  one or two segments below it (the hand run's rule);
- under a user profile: `user profile` and the two segments after `AppData\Local`
  or `AppData\Roaming`, or the first segment after the profile. **The account
  name in the path is never returned**;
- under the Windows directory: `Windows` and the next segment;
- anything else on a drive: the first two segments;
- a path that fits none of these: `path not classified`.

So the row names the product that ships the copy, and no row carries a person's
name.

OpenSSL is the software named `openssl` or `openssl_for_linux` in the inventory.

### `view="platforms"`

Source: `DeviceInfo`, the latest record per device in the last seven days.

Windows builds fall in three classes, fixed in code and taken from Microsoft's
documentation: **no TLS 1.3** (Windows 10, Windows Server 2019 and earlier),
**TLS 1.3, no hybrid groups** (Windows 11 before 24H2, Windows Server 2022),
**hybrid-capable** (Windows 11 24H2 and later, Windows Server 2025; the groups are
off by default and need a cumulative update the inventory does not check). Every
other operating system is **not classified**: what it can negotiate depends on its
libraries.

How the class is read, from what the probe found in `OSPlatform` and `OSBuild`:

| `OSPlatform` | Class |
|---|---|
| `Windows10`, `Windows10WVD`, `WindowsServer2016`, `WindowsServer2019`, and any older Windows name (`Windows7`, `Windows8`, `Windows8.1`, `WindowsServer2008`, `WindowsServer2008R2`, `WindowsServer2012`, `WindowsServer2012R2`) | no TLS 1.3 |
| `WindowsServer2022` | TLS 1.3, no hybrid groups |
| `Windows11` (and `Windows11WVD`) with a build under 26100 | TLS 1.3, no hybrid groups |
| `Windows11` (and `Windows11WVD`) with a build of 26100 or more | hybrid-capable |
| `WindowsServer2025` | hybrid-capable |
| `Windows11` with no build, the bare name `Windows`, and every other platform (Linux, macOS, Android, iOS, network devices) | not classified |

A Windows name that is in no row is not classified; the tool does not guess.

Summary title: `Operating systems: N of M devices run a Windows build whose built-in
TLS has no TLS 1.3; K run a build that supports hybrid key exchange once it is turned
on`. A class is read from the build, so the title claims no more than the build shows.

Summary evidence: first `scope` ("built-in Windows TLS by operating-system build; the
latest record per device in the last seven days; applications that ship their own TLS
library are not covered"), then `devices_seen`, `no_tls13`, `tls13_no_hybrid`,
`hybrid_capable`, `not_classified`, and the same four counted again for
internet-facing devices (`internet_facing_no_tls13`, …).

Rows: one per operating system and build, most devices first, with its class,
devices and internet-facing devices.

### Failure and partial results

- A permission, throttling or service error is the standard mapped finding.
- A table the tenant does not have (the certificate table is a preview and depends
  on Defender Vulnerability Management) is a finding that says which table is
  missing and what it would have shown. It is not "none found".
- When a view's first query succeeds and its second fails, the summary is
  returned and every value the second query supplies reads `not read`.
- Every query is bounded at 5,000 groups; see the rule on cut results above.

## The Tenable tool

`get_cryptography_exposure(max_age_days=30, limit=25)` in `tenable-mcp`.

- `max_age_days`: a host counts for a check only when that check was last seen on
  it within this many days, 1 to 365, default 30. The date is the one the plugin's
  own list carries for the host, so a host can be fresh for one check and stale
  for another. The probe confirmed it: every host on a list carries a `last_seen`
  date, and the same host carries different dates on different lists. A host can
  appear several times on one list (one entry per port and state); its date for
  that check is the latest of them. The states the probe saw are `active`, `new`
  and `resurfaced`; a state named `fixed` is skipped if it ever appears.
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

The list's shape, confirmed by the probe: `outputs[]` (each with `plugin_output`
and `states[]`) → `states[]` (`name`, `results[]`) → `results[]` (`port`,
`transport_protocol`, `application_protocol`, `severity`, `assets[]`) →
`assets[]` (`id`, `uuid`, `hostname`, `fqdn`, `ipv4`, `ipv6`, `netbios_name`,
`first_seen`, `last_seen`). The scanner's free text in `plugin_output` is never
returned. A row names its host by `hostname`, else `fqdn`, else `ipv4`.

The probe found `fqdn` and `ipv4` are plain strings. The existing
`list_vulnerability_assets` reads them as lists and so returns their first
character; that is fixed with this work, accepting either form.

**A list that is not complete.** The per-plugin list is recorded as capped (5,000
hosts, 450 days) in the design of 2026-07-14. No list in the probe was near the
cap. A list with 5,000 or more hosts is treated as cut. When a list is cut,
its count reads "at least N", and any count worked out from it by comparing lists
(`tls12_without_tls13`, `hosts_with_any_weak`, `hosts_with_tls`) reads "not
computed: the <check> list is cut", because a difference of cut lists is wrong.
The tool does not fall back to another API.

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
- **Rule for the ninth Defender tool,** fixed before the first run, as for the
  agents server: a Defender task that loses more than one run of three against the
  neutral condition counts against the tool. The tool's description may be revised
  once and measured again. If a task still loses more than one run, work stops and
  goes back to the operator; approach C is not designed here and is not built
  without a design.
- **Answers**, ten runs a cell, one scenario over an invented payload, with facts
  the rows cannot give (issued certificates that are weak; devices with an OpenSSL
  1.x copy; hosts offering TLS 1.2 without 1.3). A fact under 80% right or over
  10% wrong on either model goes to the operator before merge.

## Live check

Two contacts with the operator's platforms, both read-only, each on its own
go-ahead, both printing shapes only (no title, host name, account name or count).

1. **A probe before the mocks are written.** The design rests on a preview table
   with string columns, a beta evidence table and a list shape whose code comment
   still says live validation is pending. The probe reports: whether each Defender
   table answers; the column types; the distinct signature-algorithm names and key
   sizes (configuration values, not tenant data); whether a plugin list carries a
   date per host, which date, whether fixed results appear, and whether any list
   is at the cap.
2. **A smoke run of the finished tools,** as for the Entra tools.

The probe ran on 2026-12-19 on the operator's go-ahead. Its findings are written
into the sections above. Two things it did not settle and the smoke run checks:
whether OpenSSL appears in the inventory under any name besides the two, and what
the few disk paths that fit no rule look like.

## Left to the builder

- Sample findings, eval tasks, README and changelog wording, generated docs.

## Calls made here that the operator may reverse

1. No verdict or score.
2. One Defender tool with three views, not three tools and not one call that
   returns everything.
3. Year lines at 2030 and 2035, from NIST IR 8547.
4. OpenSSL only.
5. A host is fresh within 30 days by default.
6. The skill sits under `cross-platform/` and is named `cryptography-inventory`.
7. A routing loss sends the work back to the operator; approach C is not built
   without its own design.
8. Build now and keep the Defender half small, with Microsoft's own inventory
   announced for early 2027.
9. A cut Tenable list makes the compared counts "not computed", with no second API.
10. A key size of 0 is "not reported", not weak; the elliptic-curve sizes stay
    excluded although the probe did not see them.
11. The Disallowed certificate store is left out of every count but its own.
12. A path under a user profile never returns the account name.
13. A Linux package's epoch is dropped before its version is read.
14. The Windows class table above, including "not classified" for a Windows 11
    record with no build.
15. Rules in code, grouping in queries, with a bound of 5,000 groups a query.
16. Weak and SHA-1 are separate marks, not exclusive classes as in the hand run.
17. The existing Tenable host-list tool's first-character defect is fixed here.
18. The `platforms` headline says devices "run a Windows build whose built-in TLS has
    no TLS 1.3", not that they "cannot use TLS 1.3": a build shows only what Windows'
    own TLS supports, not applications that ship their own TLS library.
