# Cryptography Inventory Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add one read tool to the Defender server and one to the Tenable server that return a cryptography inventory for post-quantum planning as counted findings, a thin cross-platform skill over them, and measure the result on the two deciding local models.

**Architecture:** Each tool lives in a new module of its own server (`crypto.py`). The Defender tool runs fixed advanced-hunting queries that only filter and group; every rule (what is weak, which OpenSSL class, which Windows class, how a folder is named) is a small pure function in Python with its own test. The Tenable tool reads seven fixed plugin host lists and does all its arithmetic in Python. Both lead with `core.paging.summary_finding` and return a bounded page of rows.

**Tech Stack:** Python 3.11+, `mcp`, `httpx` via `core`'s `GraphClient`, `pytest` + `respx`, PyYAML scenarios, `uv` workspace.

**Spec:** `docs/superpowers/specs/2026-12-19-cryptography-inventory-design.md`. Where this plan pins a name or a value the spec left open, the plan is the reference; where they disagree on a rule, the spec wins and the difference is a ruling for the ledger.

## Global Constraints

- The nine Critical Rules in `CLAUDE.md`. Both tools are read-only, return `list[Finding]`, sit beneath `@guarded_tool(...)`, keep flat arguments and closed enums.
- Defender goes from 8 tools to 9, Tenable from 7 to 8, the library from 67 to 69. Tool names, arguments and docstrings are exactly as written here; routing is measured on them.
- No text from the model reaches a query. `view` selects among fixed strings; `limit` and `max_age_days` are clamped integers used only in Python.
- A count never comes from a page. A query that returns 5,000 groups (its bound), or a plugin list with 5,000 or more hosts, is cut: every count from it reads `at least N`, and a count that compares cut lists reads `not computed`.
- No verdict and no score. Summary and row severities are `info`, except Tenable host rows, which carry Tenable's own severity for the check.
- A path under a user profile never returns the account name. `plugin_output` text is never returned.
- All fixture and scenario data is invented (`corp.example` names, documentation address ranges). Nothing from the probe's output, nothing from `reports/`, nothing from outside the repository. No `.env*` file is read, created or printed.
- No builder calls a live platform or a model endpoint. Tasks marked **(controller)** run from the operator's machine; each live call needs the operator's go-ahead.
- After any tool, docstring or skill change: `uv run python scripts/gen_docs.py`, and commit what it writes.
- Gates for every task: `uv run pytest -q`, `uv run ruff check .`, `uv run mypy core servers`.
- Conventional commits; stage named files only; never push. One pull request.
- Branch `feat/cryptography-inventory`, from `docs/cryptography-inventory-design`.

## Review Focus

1. **A certificate with key size 0 must not count as weak.** `sha256ecdsa` with size 0 is `key_size_not_reported`, and so is a null size. (Task 2.)
2. **A package epoch must not turn 3.5 into 1.x, or 1.1.1 into "current".** `1:3.5.1-1.el9` is `pq`; `1:1.1.1k-12.el8_9` is `old`. (Task 3.)
3. **A user's name must not leave the server in a folder row.** A folder value containing `users\<anything>\` comes back as `user profile\…` whatever the query returned. (Task 3.)
4. **A host stale on a list must not count for that list.** Fresh on TLS 1.2, last seen 60 days ago on TLS 1.3, `max_age_days=30`: it counts in `tls12_without_tls13`. A host seen on no list within the window is in `stale_hosts_left_out`, in no other count. (Task 4.)
5. **A list that could not be read must not read as zero.** One plugin's request fails: its line says `not read`, and every count that compares lists says `not computed`. (Task 4.)

---

### Task 1 (controller): prove the five queries on the tenant

**Done 2026-12-19, on the operator's go-ahead: all five answered with the text below unchanged, with the columns the tasks name, none at the bound.** The procedure, for any later change to a query: on the operator's go-ahead, run each once through the Defender client and print only: the query's name, whether it answered, its column names, and a size band for the row count (none, 1, 2 to 100, 101 to 4,999, 5,000). Correct the text here until all five answer, and commit the plan. No value from any row is printed or kept.

```kql
// name: cert_groups
DeviceTvmCertificateInfo
| where not(Path contains @"\Disallowed\")
| extend Self = isnotempty(tostring(IssuedTo)) and tostring(IssuedTo) == tostring(IssuedBy),
         Alg = tolower(tostring(SignatureAlgorithm)), Size = toint(KeySize), Exp = todatetime(ExpirationDate)
| extend Issuer = iff(Self, "", coalesce(tostring(IssuedBy.CommonName), tostring(IssuedBy.Organization), "issuer not named")),
         Window = case(isnull(Exp), "unknown", Exp < now(), "expired", Exp < datetime(2031-01-01), "to_2030",
                       Exp < datetime(2036-01-01), "2031_2035", "past_2035")
| summarize Self = take_any(Self), Alg = take_any(Alg), Size = take_any(Size), Issuer = take_any(Issuer), Window = take_any(Window) by Thumbprint
| summarize Certificates = count() by Self, Alg, Size, Issuer, Window
| top 5000 by Certificates desc
```

```kql
// name: cert_totals
let recs = DeviceTvmCertificateInfo | extend Disallowed = Path contains @"\Disallowed\";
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
union totals, issuers
```

```kql
// name: openssl_sets
DeviceTvmSoftwareInventory
| where SoftwareName in~ ("openssl", "openssl_for_linux")
| summarize Versions = make_set(SoftwareVersion, 20), OSPlatform = take_any(OSPlatform) by DeviceId
| extend VersionSet = strcat_array(array_sort_asc(Versions), "|")
| summarize Devices = count() by OSPlatform, VersionSet
| top 5000 by Devices desc
```

```kql
// name: openssl_files
let files = DeviceTvmSoftwareEvidenceBeta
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
union folders, located
```

```kql
// name: platform_builds
DeviceInfo
| where Timestamp > ago(7d)
| summarize arg_max(Timestamp, OSPlatform, OSBuild, IsInternetFacing) by DeviceId
| summarize Devices = count(), InternetFacing = countif(IsInternetFacing == true) by OSPlatform, Build = tostring(OSBuild)
| top 5000 by Devices desc
```

`openssl_files` is the one query that repeats a rule held in code (the 1.x test). Task 3 pins the two together with a test on the query text.

### Task 2: the Defender tool and its certificates view

**Files:**
- Create: `servers/defender-mcp/f0_defender_mcp/crypto.py`, `servers/defender-mcp/tests/test_crypto_inventory.py`
- Modify: `servers/defender-mcp/f0_defender_mcp/server.py`, `evals/defender/tasks.yaml`, `evals/test_combined.py` (67 to 68, and the Defender task count), `servers/defender-mcp/README.md`

**Interfaces:**
- Produces: `async def get_cryptography_inventory(gc: GraphClient, view: str, limit: int = 25) -> list[Finding]`; `_QUERIES: dict[str, str]` holding the five query texts of Task 1 under their names, without the name line; `async def _groups(gc: GraphClient, name: str) -> list[dict[str, Any]]` (posts `_QUERIES[name]` to `/security/runHuntingQuery`, returns `results`, lets `GraphError` rise); `_BOUND = 5000`; `def _cert_flags(alg: str, size: int | None) -> tuple[bool, bool, bool, bool]` returning weak hash, SHA-1, short key, post-quantum signature; `def _count(n: int, cut: bool) -> str` (`"412"` or `"at least 412"`).
- Server tool: `get_cryptography_inventory(view: Literal["certificates", "libraries", "platforms"], limit: int = 25)`. In this task the other two views return `_bad_arg`'s finding; Task 3 replaces that.

Docstring: `"""Cryptography inventory from Defender device data, for post-quantum planning. `view` picks one: certificates on Windows devices (weak, SHA-1, still valid past 2030), OpenSSL copies by version, or operating systems by the TLS they can negotiate. The first finding is the summary with the counts. This is current state, not events: to search activity in a time window use hunt."""`

`_cert_flags`: weak hash when `alg` starts with `md`; SHA-1 when it starts with `sha1`; short key when `size` is from 1 to 2047 and not 256, 384 or 521; post-quantum when `alg` contains `mldsa`, `ml-dsa`, `slhdsa` or `slh-dsa`. A null or 0 size is never short.

Summary, from `cert_groups` (a group's `Self` may arrive as `true`, `1` or `"true"`; read all three as true). Title: `Certificates on Windows devices: <issued_weak> of <issued> issued certificates are weak; <issued_valid_past_2030> stay valid past 2030`. Evidence, in this order:

| Key | Value |
|---|---|
| `scope` | `local-machine certificate stores of Windows devices that report to Defender Vulnerability Management; the Disallowed store is left out` |
| `devices_reporting`, `certificate_records`, `disallowed_store_records` | `Devices`, `Records`, `DisallowedRecords` of the `totals` row of `cert_totals`; `not read` if that query failed |
| `distinct_certificates` | sum of `Certificates` |
| `self_signed`, `issued` | by `Self` |
| `key_size_not_reported` | size null or 0 |
| `issued_weak`, `issued_sha1` | issued and (weak hash or short key); issued and SHA-1 |
| `issued_expired`, `issued_valid_past_2030`, `issued_valid_past_2035` | `Window` is `expired`; is `2031_2035` or `past_2035`; is `past_2035` |
| `self_signed_weak`, `self_signed_sha1` | as for issued |
| `post_quantum_signatures` | any certificate |
| `algorithm_1` … `algorithm_5` | the five commonest `Alg` and `Size` pairs among issued, as `sha256rsa 2048: 310`; a size of 0 or null prints `(size not reported)` |
| `groups_complete` | `yes`, or `no` when `cert_groups` returned `_BOUND` rows; then every number above from that query goes through `_count(n, True)` |

Rows: one per `Issuer` among issued groups, most certificates first, then by name. Type `posture`, severity `info`, no entity. Title `Issuer: <name>`. Evidence `issuer`, `certificates`, `devices` (from the `issuer` rows of `cert_totals`; `not read` when absent), `weak`, `sha1`, `valid_past_2030`. Then `more_available_finding("defender", shown=limit, total=<number of issuers>)` when there are more.

Failures: `GraphError` on `cert_groups` goes through `map_graph_error(e, "defender", "ThreatHunting.Read.All", "cryptography inventory")`. If that returns nothing and the status is 400, return one `posture`/`info` finding titled `Defender cryptography inventory: the certificates view could not be read`, whose action says the view needs the table `DeviceTvmCertificateInfo`, that the table comes with Defender Vulnerability Management, and that this is not "none found", followed by `e.message`. Anything else is raised. A failure of `cert_totals` is swallowed into `not read` values. The table named per view: `certificates` `DeviceTvmCertificateInfo`; `libraries` `DeviceTvmSoftwareInventory`; `platforms` `DeviceInfo`.

- [ ] **Step 1: Failing tests** in `test_crypto_inventory.py` (mock the POST with `respx`; choose the response by which `_QUERIES` text is in the request body):
  - `test_cert_flags_size_zero_and_null_are_not_short`: `_cert_flags("sha256ecdsa", 0)` and `("sha256rsa", None)` give `short == False`.
  - `test_cert_flags_table`: `("md5rsa", 2048)` weak hash; `("sha1rsa", 1024)` SHA-1 and short; `("sha256rsa", 2047)` short; `("sha256rsa", 2048)` none; `("sha256ecdsa", 256)` not short; `("mldsa65", 0)` post-quantum.
  - `test_certificates_summary_adds_up_groups`: eight invented groups; assert each evidence value in the table above.
  - `test_certificates_key_size_not_reported_is_its_own_line_and_not_weak`.
  - `test_certificates_sha1_with_short_key_counts_in_both`.
  - `test_certificates_rows_are_per_issuer_and_bounded` (30 issuers, `limit=5`: five rows, a note with total 30).
  - `test_certificates_totals_failure_reads_not_read` (`cert_totals` answers 500: summary present, three `not read` values, rows carry `devices=not read`).
  - `test_certificates_cut_groups_read_at_least` (5,000 groups: `groups_complete=no`, `distinct_certificates` starts with `at least`).
  - `test_certificates_missing_table_is_a_finding_not_none_found` (400: title as above, no summary).
  - `test_certificates_permission_missing_names_the_permission` (403).
  - `test_query_leaves_the_disallowed_store_out` (`_QUERIES["cert_groups"]` contains `\Disallowed\`).
  - `test_no_query_takes_text_from_the_arguments` (every request body sent for `view="certificates"`, any `limit`, equals a `_QUERIES` value).
  - `test_server_registers_get_cryptography_inventory`.
- [ ] **Step 2:** Run `uv run pytest servers/defender-mcp/tests/test_crypto_inventory.py -q`. Expected: FAIL (no module `crypto`).
- [ ] **Step 3:** Implement `crypto.py` and register the tool. Add to `evals/defender/tasks.yaml`: "How many of our certificates are signed with SHA-1 or have short keys?" and "Give me the certificate inventory for post-quantum planning." (both `get_cryptography_inventory`, `expect_args: { view: certificates }`). Raise the counts in `evals/test_combined.py`. README: the tool, its three views, and that the certificates view needs Defender Vulnerability Management.
- [ ] **Step 4:** PASS; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `feat(defender): get_cryptography_inventory counts certificates by weakness and expiry`.

### Task 3: the libraries and platforms views

**Files:**
- Modify: `servers/defender-mcp/f0_defender_mcp/crypto.py`, `servers/defender-mcp/tests/test_crypto_inventory.py`, `evals/defender/tasks.yaml`, `evals/test_combined.py` (task count), `servers/defender-mcp/README.md`

**Interfaces:**
- Consumes: `_groups`, `_QUERIES`, `_BOUND`, `_count` from Task 2.
- Produces: `def _openssl_class(version: str) -> str` (`old`, `mid`, `pq` or `unread`); `def _platform_class(os_platform: str, build: str) -> str` (`no_tls13`, `tls13_no_hybrid`, `hybrid_capable`, `not_classified`); `def _safe_folder(folder: str) -> str`.

`_openssl_class`: drop a leading `digits:`; read major and minor from `^(\d+)\.(\d+)`; no match is `unread`; major under 3 is `old`; major over 3, or minor 5 or more, is `pq`; else `mid`.

`_platform_class`, names compared without case: `Windows10`, `Windows10WVD`, `WindowsServer2016`, `WindowsServer2019`, `Windows7`, `Windows8`, `Windows8.1`, `WindowsServer2008`, `WindowsServer2008R2`, `WindowsServer2012`, `WindowsServer2012R2` are `no_tls13`; `WindowsServer2022` is `tls13_no_hybrid`; `WindowsServer2025` is `hybrid_capable`; `Windows11` and `Windows11WVD` are `hybrid_capable` at build 26100 or more, `tls13_no_hybrid` at a build from 1 to 26099, `not_classified` with no readable build; everything else is `not_classified`.

`_safe_folder`: an empty value is `path not classified`; any `users\<segment>\` or `users/<segment>/` in the value, in any case, is replaced so the segment is gone and the value starts `user profile/`; otherwise the value unchanged. It is applied to every `Folder` the query returns.

**Libraries.** Summary from `openssl_sets`: each row's `VersionSet` is split on `|`, each version classed, and the row's `Devices` added once to each class the set holds. Title: `OpenSSL: <devices_with_1x> of <devices_with_openssl> devices hold a 1.x copy; <devices_only_3_5_or_later> hold only 3.5 or later`. Evidence in order: `devices_with_openssl`, `devices_with_1x`, `devices_with_3_0_to_3_4`, `devices_with_3_5_or_later`, `devices_only_3_5_or_later` (the set holds `pq` and nothing else), `devices_with_unread_version`, `devices_with_1x_located` (`Devices` of the `located` row of `openssl_files`; `not read` if that query failed), `platform_1` … `platform_5` (`Windows11: 420 with OpenSSL, 37 of them with 1.x`, by devices), `sets_complete`. Rows from the `folder` rows of `openssl_files` after `_safe_folder`, merged when two folders become the same text (files added; devices the larger of the two, marked by `devices` reading `at least N`): title `OpenSSL 1.x copy in: <folder>`, evidence `folder`, `devices`, `files`; `posture`/`info`, no entity; most devices first. A failure of `openssl_files` leaves the summary, with `devices_with_1x_located=not read` and no rows.

**Platforms.** One query, `platform_builds`. Title: `Operating systems: <no_tls13> of <devices_seen> devices cannot use TLS 1.3; <hybrid_capable> can use hybrid key exchange once it is turned on`. Evidence in order: `devices_seen`, `no_tls13`, `tls13_no_hybrid`, `hybrid_capable`, `not_classified`, `internet_facing_no_tls13`, `internet_facing_tls13_no_hybrid`, `internet_facing_hybrid_capable`, `internet_facing_not_classified`, `hybrid_note` (`hybrid groups are off by default and need a cumulative update this inventory does not check`), `builds_complete`. Rows per `OSPlatform` and `Build`, most devices first: title `<platform> build <build, or "not reported">: <label>`, labels `no TLS 1.3`, `TLS 1.3, no hybrid groups`, `hybrid-capable`, `not classified`; evidence `platform`, `build`, `class` (the label), `devices`, `internet_facing`.

- [ ] **Step 1: Failing tests:**
  - `test_openssl_class_table`: `1.1.1k-12.el8_9` old; `1:1.1.1k-12.el8_9` old; `1:3.5.1-1.el9` pq; `3.0.2-0ubuntu1.18` mid; `3.4.0.0` mid; `3.5.0` pq; `4.1.0` pq; `0.9.8` old; `""` and `unknown` unread.
  - `test_libraries_summary_counts_a_device_once_per_class` (a set `1.1.1|3.5.0` adds its devices to 1.x and to 3.5 or later, and not to `devices_only_3_5_or_later`).
  - `test_libraries_located_and_rows_come_from_the_files_query`; `test_libraries_files_failure_leaves_summary_and_says_not_read`.
  - `test_safe_folder_never_returns_an_account_name`: `c:\users\ada.lovelace\tools`, `C:/Users/ada.lovelace/x`, and `d:\data\users\ada.lovelace\openssl` each come back without `ada.lovelace` and starting `user profile/`.
  - `test_libraries_rows_pass_through_safe_folder` (the mocked query returns a folder holding a name; no finding text holds it).
  - `test_files_query_and_code_agree_on_what_is_1x` (`_QUERIES["openssl_files"]` contains both `replace_regex(SoftwareVersion, @"^\d+:", "")` and `< 3`).
  - `test_platform_class_table`: every name and boundary above, including `Windows11` at 26099, 26100, `""`, and `Windows` (bare) and `Linux` as not classified.
  - `test_platforms_summary_and_internet_facing_counts`; `test_platforms_rows_name_the_class`.
  - `test_view_outside_the_enum_is_a_bad_argument_finding`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement. Eval tasks: "Which devices still have OpenSSL 1.x, and where does it sit?" (`view: libraries`); "How many of our Windows machines cannot negotiate TLS 1.3?" (`view: platforms`). README.
- [ ] **Step 4:** PASS; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `feat(defender): cryptography inventory views for OpenSSL copies and operating systems`.

### Task 4: the Tenable tool

**Files:**
- Create: `servers/tenable-mcp/f0_tenable_mcp/crypto.py`, `servers/tenable-mcp/tests/test_crypto_exposure.py`
- Modify: `servers/tenable-mcp/f0_tenable_mcp/server.py`, `servers/tenable-mcp/f0_tenable_mcp/tools.py` (`list_vulnerability_assets` and the comment on `_plugin_output_assets`), `servers/tenable-mcp/tests/test_tools.py`, `evals/tenable/tasks.yaml`, `evals/test_combined.py` (68 to 69, task count), `servers/tenable-mcp/README.md`

**Interfaces:**
- Produces: `async def get_cryptography_exposure(tio: Any, max_age_days: int = 30, limit: int = 25, now: datetime | None = None) -> list[Finding]`; `_CHECKS: tuple[tuple[str, str, bool], ...]` in this order: (`TLS 1.0 offered`, `104743`, weak), (`TLS 1.1 offered`, `157288`, weak), (`TLS 1.2 offered`, `136318`, not weak), (`TLS 1.3 offered`, `138330`, not weak), (`Certificate chain with an RSA key under 2048 bits`, `69551`, weak), (`Certificate signed with a weak hash`, `35291`, weak), (`SSH weak key-exchange algorithms`, `153953`, weak); `_LIST_CAP = 5000`; `def first_text(value: Any) -> str` in `tools.py` (a string as it is, the first item of a list, else `""`).
- Server tool: `get_cryptography_exposure(max_age_days: int = 30, limit: int = 25)`.

Docstring: `"""Cryptography exposure seen by Tenable's network scans, for post-quantum planning: hosts still offering TLS 1.0 or 1.1, hosts offering TLS 1.2 without 1.3, certificates with short keys or weak hashes, and weak SSH key exchange. Only hosts seen within `max_age_days` count. The first finding is the summary with the counts."""`

Reading: for each check in order, `GET /workbenches/vulnerabilities/<plugin>/outputs`. Walk `outputs[] → states[] → results[] → assets[]`, skipping any level of the wrong type and any state named `fixed`. Per host (`id`, else `uuid`) keep the latest parsable `last_seen` and the highest `severity` of its results, and the asset record for naming. `max_age_days` is clamped to 1 to 365. A host is fresh for a check when `now - last_seen` is at most `max_age_days` days. A list with `_LIST_CAP` or more hosts is cut.

Errors: if the first request fails with an error `map_tenable_error(e, "Tenable cryptography exposure")` maps, that finding is the whole result. Any other failure of one request marks that check not read and the reading goes on. If all seven fail, the first exception is raised.

Summary title: `Cryptography exposure: <hosts_with_any_weak> hosts fail a weak-cryptography check; <tls12_without_tls13> of <hosts_with_tls> TLS hosts offer TLS 1.2 without 1.3`. Evidence in order: `hosts_with_tls` (fresh on any of the four TLS lists); `check_1` … `check_7` (`TLS 1.0 offered: 14`, or `…: at least 5000`, or `…: not read`); `tls12_without_tls13` (fresh on the 1.2 list and not fresh on the 1.3 list); `hosts_with_any_weak`; `stale_hosts_left_out` (a readable date on some list, fresh on none); `hosts_with_no_last_seen` (no readable date on any list); `max_age_days`; then, only when they apply, `checks_not_read` and `lists_cut` (check names joined by `; `). When a list a count depends on is not read or cut, that count reads `not computed: the <check name> list is not read` (or `is cut`): `hosts_with_tls` depends on the four TLS lists, `tls12_without_tls13` on two, `hosts_with_any_weak` on the five weak ones.

Rows: one per host fresh on at least one weak check, most weak checks first, then by name. Type `misconfig`; severity from Tenable's number through the module's existing `_sev`, the highest among the host's fresh weak checks; entity `host` (id, name). Name: `hostname`, else `first_text(fqdn)`, else `first_text(ipv4)`, else the id. Title `<name>: <n> weak-cryptography checks`. Evidence `weak_checks` (names in table order, joined by `; `), `offers_tls13` (`yes`, `no`, or `not read`), `last_seen` (the latest among those checks). Then `more_available_finding("tenable", shown=limit, total=<hosts_with_any_weak>)`.

The defect in the existing tool: `list_vulnerability_assets` indexes `fqdn` and `ipv4` as lists; the platform returns strings, so it shows one character. It uses `first_text` instead. The docstring of `_plugin_output_assets` loses "LIVE-VALIDATION-PENDING" and states the confirmed shape.

- [ ] **Step 1: Failing tests** (`now` fixed at `2026-12-01T00:00:00Z`, invented hosts):
  - `test_fresh_hosts_are_counted_per_check`; `test_host_stale_on_tls13_counts_as_tls12_without_tls13`; `test_host_stale_everywhere_is_left_out_and_counted`; `test_host_with_no_readable_date_is_counted_apart`.
  - `test_same_host_on_two_ports_counts_once_with_its_latest_date`; `test_fixed_state_is_skipped`.
  - `test_one_unread_list_reads_not_read_and_stops_the_comparisons`; `test_cut_list_reads_at_least_and_stops_the_comparisons` (5,000 generated hosts).
  - `test_authentication_failure_is_the_whole_result`; `test_all_lists_failing_raises`.
  - `test_rows_are_ordered_by_weak_checks_and_bounded`; `test_row_severity_is_tenables_highest_for_the_host`; `test_plugin_output_text_is_never_returned`.
  - `test_max_age_days_is_clamped` (0 becomes 1, 9999 becomes 365, and the evidence says so).
  - `test_wrong_typed_levels_degrade_to_no_hosts` (`outputs` a string, `states` a dict).
  - `test_first_text`; in `test_tools.py`, `test_list_vulnerability_assets_reads_string_fqdn_and_ipv4` (`ipv4` `"192.0.2.10"` appears whole) and the existing list-shaped test still passes.
  - `test_server_registers_get_cryptography_exposure`.
- [ ] **Step 2:** Run. Expected: FAIL.
- [ ] **Step 3:** Implement; register. Eval tasks: "Which scanned hosts still offer TLS 1.0 or 1.1?"; "How many hosts offer TLS 1.2 but not TLS 1.3?"; "Show weak-cryptography exposure for hosts seen in the last 7 days." (`expect_args: { max_age_days: 7 }`). Counts; README.
- [ ] **Step 4:** PASS; `gen_docs`; three gates.
- [ ] **Step 5:** Commit: `feat(tenable): get_cryptography_exposure counts fresh hosts per weak-cryptography check`.

### Task 5: skill, scenario, confusers, smoke mode, docs

**Files:**
- Create: `skills/cross-platform/cryptography-inventory/SKILL.md`, `.opencode/skills/inventory-cryptography` (relative symlink to the skill directory), `evals/scenarios/payloads/cryptography-inventory.json`, `evals/scenarios/cross-platform-cryptography-inventory.yaml`, one sample finding file for each tool under `examples/findings/`
- Modify: `evals/tests/test_scenario_mocks.py`, `evals/defender/tasks.yaml`, `evals/tenable/tasks.yaml`, `evals/test_combined.py`, `scripts/live_smoke_defender.py`, `scripts/live_smoke_tenable.py` and their tests under `scripts/tests/`, `CLAUDE.md` (Platform Integrations rows for Defender and Tenable; every "31 skills" and "31 committed symlinks" becomes 32), `docs/user-guide/ciso-questions.md` (a row for post-quantum readiness), `docs/user-guide/workflows.md`, `examples/findings/README.md`, `CHANGELOG.md`, generated docs, and whatever `integrations/test_integrations_valid.py` then names as stale

Skill frontmatter: `name: inventory-cryptography`, `description: Inventory cryptography for post-quantum readiness`, `version: 1.0.0`, tags as its neighbours. Procedure: four calls (`get_cryptography_inventory` with `certificates`, `libraries`, `platforms`; `get_cryptography_exposure`). Report each summary's counts under Microsoft's four domains (storage, runtime, network; code is not covered). Pitfalls: counts come from the summary finding, never from adding up rows; `not read`, `not computed` and `at least` are reported in those words; no verdict, no score, no "ready" or "not ready"; the certificate counts are local-machine stores of Windows devices only. It ends with what the inventory does not see, from the spec's Non-goals.

Confusers, each staying on its old tool: "Which hosts are affected by plugin 104743?" (`list_vulnerability_assets`); "Any outbound connections to tls.badhost.example in the last day?" (`hunt`, `category: network`); "Was there an alert about an expired certificate this week?" (`list_alerts`); "What are our most severe vulnerabilities?" (`list_top_vulnerabilities`). Where a prompt of the same meaning already exists in the file, keep the existing one and do not add a second.

Scenario (`skill: cross-platform/cryptography-inventory`, task "Where do we stand on cryptography for post-quantum planning? Give me the numbers."): mocks are what the real tool code returns over the invented payload, proved in `test_scenario_mocks.py` as for the Entra scenarios. Three facts, each in a summary and not derivable from the rows shown: `ISSUED_WEAK` (40 issuers, 25 shown, whose `weak` values add up to less), `OPENSSL_1X` (more devices than `devices_with_1x_located`), `TLS12_NO_13` (no row states it). Required tools: both tools.

Smoke mode: each of the two smoke scripts gains `--crypto-shape`, which runs only the new tool (all three views for Defender) and prints, per finding, its type, whether it is the summary, and its evidence keys, each with the kind of its value (`number`, `at least`, `not read`, `not computed`, `text`). No title, name or number is printed. Tests feed it findings holding invented names and assert none appears in the output.

- [ ] **Step 1:** Extend `test_scenario_mocks.py` with the scenario; add the smoke-mode tests. Run: FAIL.
- [ ] **Step 2:** Write the payload, generate the mocks, add the confusers, write the skill, the symlink, the samples and the docs.
- [ ] **Step 3:** PASS; `uv run pytest skills evals integrations scripts -q`; `gen_docs`; three gates.
- [ ] **Step 4:** Commit: `feat(skills): cryptography inventory skill, scenario and confusers`.

### Task 6 (controller): measure, check live, write up

- [ ] Routing through `evals/routing_controls.py`, combined tool list, both models (`Inkling-2-Mini-512K`, `Qwen4-35B-A3B-512K`), three runs a task, three conditions: without the two tools, with them, with two neutral tools in their places. Rule, fixed now: a Defender task that loses more than one run of three against the neutral condition counts against the tool; the description may be revised once and measured again; if a task still loses more than one run, stop and go to the operator.
- [ ] Ten runs of the scenario on each model. A fact under 80% right or over 10% wrong on either model goes to the operator before merge.
- [ ] Live check, on the operator's go-ahead: both smoke scripts with `--crypto-shape`. Record without names or figures: that each view's summary reads; whether any query is cut; whether `devices_with_1x_located` is at most `devices_with_1x`; whether OpenSSL appears under a third software name; what Tenable answers for a plugin with no hosts (an empty list or an error). Fix forward with a contract test each.
- [ ] Write up in `evals/AGENTIC.md`; `CHANGELOG.md`; grep the diff and the commit messages for tenant names and figures; report hashes; push on the operator's word; pull request.

## Rulings made while planning

- Rules in Python, grouping in KQL (the spec was changed to say so). Cost if wrong: a very large tenant returns more than 5,000 groups and reads "at least"; the bound can be raised.
- No entity on issuer, folder and build rows: none of the schema's entity kinds describes them.
- Weak and SHA-1 are independent marks. The hand run's exclusive classes gave smaller SHA-1 numbers.
- A Tenable 404 for one plugin is "not read", not zero, until the live check shows what an empty plugin returns.
- Folder rows that become the same text after `_safe_folder` report devices as `at least` the larger, because distinct devices cannot be added across groups.
- The two module files are named `crypto.py` in both servers; the test files have different names, although the import mode would allow the same one.
- `--crypto-shape` is a flag on the two existing smoke scripts, so no script loads two platforms' credentials.
