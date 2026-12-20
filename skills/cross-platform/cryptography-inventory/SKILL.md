---
name: inventory-cryptography
description: Inventory cryptography for post-quantum readiness
version: 1.0.0
metadata:
  hermes:
    tags: [security, ciso, cryptography, post-quantum, defender, tenable, cross-platform]
    category: security
---

# Inventory Cryptography (Cross-Platform)

## When to Use

The user wants to know **what cryptography the estate depends on**, usually to plan
for post-quantum migration. Triggers: "where do we stand on post-quantum", "how many
certificates are weak", "which hosts still offer TLS 1.0", "do we still run OpenSSL
1.x", "cryptography inventory", "crypto bill of materials". Best paired with the
**CISO** or **Security Engineer** persona.

This is a **current-state count**, not an event search. To look for activity in a
time window use `hunt`; to find hosts for one known vulnerability use
`list_vulnerability_assets`.

## Tools

Base tool names (your runtime prefixes them). Two read-only tools, four calls:

- Defender `get_cryptography_inventory` with `view` set to `certificates`,
  `libraries`, then `platforms`.
- Tenable `get_cryptography_exposure`.

Microsoft describes cryptography in four domains. This inventory covers three:

- **Storage** — certificates (`certificates` view).
- **Runtime** — OpenSSL copies (`libraries` view) and operating-system builds
  (`platforms` view).
- **Network** — what Tenable scans: TLS versions, weak certificates, SSH key exchange
  (`get_cryptography_exposure`).
- **Code** — **not covered**. Say so.

## Procedure

Work **one call at a time**; do not batch.

1. Call `get_cryptography_inventory` with `view` = `certificates`. The **first
   finding is the summary**; read its counts. The rows after it are issuers, a page
   only.
2. Call it again with `view` = `libraries` (OpenSSL copies by version) and again
   with `view` = `platforms` (operating systems by the TLS they can negotiate).
3. Call `get_cryptography_exposure` (default arguments). Its first finding is the
   summary of hosts per weak-cryptography check; the rows are hosts with a weak check.
4. **Report each summary's counts under the domains above**: storage, runtime,
   network, and a line that code is not covered. Quote counts from the summary's
   evidence, in its own words and with its own scope (for example, certificates are
   counted per distinct certificate, OpenSSL per device).
   State each window beside its counts: the Tenable counts are of hosts seen within
   `max_age_days`, with `stale_hosts_left_out` left out; the `platforms` view covers
   devices seen in the last seven days and built-in Windows TLS only.
5. A view that returns a posture finding saying it could not be read, or a finding
   that says authentication failed, rate limited or temporarily unavailable, is
   **not assessed** (never zero). Say which part and why, and keep going.
6. A summary titled "... this is not \"none found\"" means nothing reports to that
   inventory. Report it in those words, not as zero.

## Pitfalls

- **Counts come from the summary finding, never from adding up rows.** The rows are a
  page: issuers, folders, builds, hosts. A total made by adding them is wrong
  whenever there are more rows than the page shows.
- **Report `not read`, `not computed` and `at least` in those words.** `at least 5000`
  means the platform's answer was cut; it is a floor, not a count. `not computed`
  means a count that needs a complete list did not have one. Never turn them into a
  number or into zero.
- **No verdict, no score, no "ready" or "not ready".** The tools state counts and the
  skill reports them. Do not average them, grade them or rank the estate.
- **Certificate counts are the local-machine stores of Windows devices** that report
  to Defender Vulnerability Management, with the Disallowed store left out. They are
  not every certificate in the organisation.
- A count of devices holding OpenSSL 1.x and a count of devices where its file was
  located are two different numbers (`devices_with_1x` and `devices_with_1x_located`).
  Use the first for "how many", and mention the second only for "where".
- Hybrid key exchange is off by default and needs a cumulative update the inventory
  does not check; "a build that supports hybrid key exchange once it is turned on" is
  not "uses hybrid".
- Do not retry a view that could not be read in a loop.

## What the inventory does not see

State these plainly when you report; they bound every number above.

- It gives **no readiness verdict or score**.
- Among libraries it knows **only OpenSSL**. Not Java runtimes, .NET, BoringSSL,
  GnuTLS or NSS.
- It sees **nothing inside applications or source code**.
- It sees **no cloud key services**.
- It sees **no network gear, and no hosts that no scan reaches**.
- It sees **no VPN or SSH configuration** beyond what a Tenable plugin reports.
- Certificates come **only from the local-machine stores of Windows devices that
  report to Defender Vulnerability Management**.

## Verification

Every number in the answer traces to a summary finding's evidence, with its own
`at least`, `not read` or `not computed` wording intact; the answer is laid out by
storage, runtime and network with code named as not covered; it contains no verdict,
no score, and no sum made from rows; and the closing section's seven limits are stated.
