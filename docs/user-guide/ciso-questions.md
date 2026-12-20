# Questions a CISO can ask today

Twenty-nine questions a board, a regulator or a peer is likely to ask in 2026,
each mapped to the read tools that answer it. Together they use every tool on
nine servers (all but LimaCharlie). Ask them one at a time, in the CISO persona;
tools are named by base name, as in the [tool reference](../reference/tools/README.md).

The themes come from published 2026 question lists and threat reports (sources at
the end): identity is the main way in, AI agents act with unclear ownership,
exploited vulnerabilities have overtaken stolen credentials, and boards want proof
in business terms.

> A question is only as good as the platform behind it. If a server is not
> configured, or its platform does not answer, the tool returns a "not assessed"
> finding. Report that as a gap, never as a zero.

## Posture in business terms

| # | Question | Tools |
|---|---|---|
| 1 | What is our security posture today, on one page? | `get_secure_score`, `get_defense_score`, `get_compliance_summary`, `get_vulnerability_summary`, `get_dlp_summary`, `get_detection_coverage` (the [`roll-up-ciso-risk`](../reference/skills.md) skill gathers these) |
| 2 | Is our defense score improving or declining over the last 90 days? | `get_defense_score` with `over_time=true` |
| 3 | Which risks have we knowingly accepted instead of fixing? | `list_risk_acceptances` |

## Identity

| # | Question | Tools |
|---|---|---|
| 4 | Where do we not require MFA, who cannot use it, and is legacy authentication blocked? | `list_conditional_access_policies`, `get_mfa_registration` (administrators who cannot use MFA; `scope` `all` for every member) |
| 5 | Who holds the roles that could take over the tenant, how many are there, and who was given one recently? | `list_privileged_role_assignments`, `list_directory_changes` (category `roles`) |
| 6 | Which accounts does Entra consider at risk right now, and why? | `list_risky_users`, `list_risk_detections` |
| 7 | Is this one executive or administrator account at risk? | `get_user_risk` |
| 8 | Are we seeing password spray or brute-force sign-in failures this week? | `list_sign_ins` (outcome `failed`; cloud sign-ins), `hunt` (category `logon`; logons on devices) |

## AI agents and non-human identities

| # | Question | Tools |
|---|---|---|
| 9 | How many AI agents and AI tools exist in our tenant, by kind? | `get_agent_summary` |
| 10 | Which hosts run coding agents, and which of those run tools without asking the user or sit on servers? | `list_endpoint_agents`; `hunt` (category `process`) to confirm actual runs |
| 11 | Which cloud agents have no owner, hold privileged or tenant-wide access, or sit idle with access? | `list_cloud_agents`, `get_agent` |
| 12 | Who is sending traffic to AI services, and is DLP catching sensitive data on the way? | `hunt_dns_web` (surface `web`), `hunt` (category `network`), `list_dlp_alerts` |

Question 12 is only partly answerable: the tools show who reached an AI service
and whether a DLP policy matched, not what was typed into a prompt.

## Detection and response

| # | Question | Tools |
|---|---|---|
| 13 | If we were breached tomorrow, which attack tactics would we not detect? | `get_detection_coverage` |
| 14 | What telemetry do we really collect, and what is missing? | `list_data_sources` |
| 15 | What is open in front of the SOC right now, and is anything unassigned? | `list_incidents`, `list_sentinel_incidents`, `list_alerts`, `run_kql` for a trend |
| 16 | For our worst open incident, which hosts and accounts are involved? | `get_incident` |
| 17 | Can we cut a compromised host off the network in minutes, with a human approving? | `isolate_host`, `release_host` ([gated writes](gated-actions.md)) |

## Proof that controls work

| # | Question | Tools |
|---|---|---|
| 18 | Which attack techniques get past our controls most often? | `get_weak_techniques` |
| 19 | Do we have tests for a named ransomware actor's techniques, and how did they go? | `find_tests`, `get_test`, `list_test_executions` |
| 20 | Are we validating continuously, and is the test fleet healthy? | `list_schedules`, `list_tasks`, `get_task_status`, `get_fleet_health`, `list_agents` |
| 21 | Prove it now: run or schedule a test on a host or a group. | `run_test`, `schedule_test`, `set_schedule_status`, `cancel_tasks` ([gated writes](gated-actions.md)) |

Questions 13 and 18 are one question seen from two sides. Sentinel says which
tactics have a detection rule; ProjectAchilles says which techniques got through
in a test. A tactic that is covered in one and weak in the other is the finding
to act on first.

## Exposure

| # | Question | Tools |
|---|---|---|
| 22 | What is our vulnerability exposure, and what do we patch first? | `get_vulnerability_summary`, `list_top_vulnerabilities`, `get_vulnerability_info` |
| 23 | Which hosts carry our worst vulnerability, and what else is wrong with them? | `list_vulnerability_assets`, `get_asset_vulnerabilities` |
| 24 | Are we scanning everything, and recently? | `list_scans`, `list_assets` |

## Endpoints

| # | Question | Tools |
|---|---|---|
| 25 | Are the devices that touch our data managed, encrypted and compliant, and what rules define that? | `get_compliance_summary`, `list_managed_devices`, `get_managed_device`, `list_compliance_policies`, `list_configuration_profiles` |
| 26 | Which devices have gone dark? | `list_stale_devices` |

## Data and network

| # | Question | Tools |
|---|---|---|
| 27 | Is sensitive data leaving, is classification deployed, and are departing users taking data? | `get_dlp_summary`, `list_dlp_alerts`, `list_sensitivity_labels`, `list_insider_risk_alerts` |
| 28 | After an incident, can we reconstruct who accessed what and where traffic went? | `search_office_activity`, `search_audit_log`, `get_audit_results`, `hunt_firewall`, `hunt_dns_web` (surfaces `dns`, `vpn`), `hunt` (categories `network`, `email`), `run_hunting_query` |

## Cryptography

| # | Question | Tools |
|---|---|---|
| 29 | Where do we stand on cryptography for post-quantum readiness: which certificates are weak, which devices run old OpenSSL or an operating system without TLS 1.3, and which scanned hosts offer weak protocols? | `get_cryptography_inventory` (views `certificates`, `libraries`, `platforms`), `get_cryptography_exposure` (the [`inventory-cryptography`](../reference/skills.md) skill makes the four calls) |

Question 29 gives counts, not a readiness verdict. It sees certificates in the
local-machine stores of Windows devices, OpenSSL copies, operating-system builds
and what Tenable scans; it does not see code, cloud key services or network gear.

## Reading the answers

- **Zero open alerts is not zero risk.** "No open DLP alerts" says nothing was
  raised and left open. It does not say the policies cover the data that matters.
- **Lists are capped.** Most list tools return 25 rows and a note when more
  exist. Quote the note ("showing 25 of 40"), not the row count.
- **Subset counts are not added.** The agent summary says "12 unowned, 5 of them
  with reach": that is 12 agents, not 17.
- **The gated writes in questions 17 and 21 are actions.** They change a live
  platform and need the write flag and a human approval each time.

## Questions these tools cannot answer

| Question | Why not |
|---|---|
| Which third parties could materially disrupt us? | No supplier or vendor-risk data source |
| What does an outage of a critical service cost, and do backups restore? | No business-impact or backup data source |
| Is application security ready for code written with AI tools? | No code or pipeline scanner is connected |
| What is our regulatory compliance score? | Microsoft Purview Compliance Manager exposes no API for it |
| Are we ready for post-quantum cryptography? | Partly. `run_hunting_query` can inventory certificate algorithms, key sizes and cryptographic library versions that Defender collects, and Tenable plugins show which hosts still offer old TLS versions. That is an inventory of today's cryptography, not a readiness verdict: negotiated key exchange, cloud services and firmware are out of view. |

## Sources

- [CSO Online: 15 tough cybersecurity questions every CISO must answer](https://www.csoonline.com/article/4181920/15-tough-cybersecurity-questions-every-ciso-must-answer.html)
- [ISACA: Five questions cybersecurity professionals will need to answer in 2026](https://www.isaca.org/resources/news-and-trends/isaca-now-blog/2026/five-questions-cybersecurity-professionals-will-need-to-answer-in-2026)
- [Gartner: Top cybersecurity trends for 2026](https://www.gartner.com/en/newsroom/press-releases/2026-02-05-gartner-identifies-the-top-cybersecurity-trends-for-2026)
- [Palo Alto Networks Unit 42: Global Incident Response Report 2026](https://www.paloaltonetworks.com/resources/research/unit-42-incident-response-report)
- [Microsoft: Plan cryptographic agility and post-quantum readiness](https://learn.microsoft.com/security/saf/foundations/post-quantum-cryptography-readiness)
