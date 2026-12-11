# Sources

| Source | Date | Used for |
|---|---|---|
| [FBI FLASH-20261113-001](https://www.ic3.gov/CSA/2026/261113.pdf) (TLP:CLEAR) | 2026-11-13 | Storm-3358 ARTEX servers and WISP C2, Storm-0940 sign-in IPs, South Korea campaign proxies, xcai.pro, mitigations |
| [Amazon Threat Intelligence](https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/) | 2026-11-13 | AI-API-key theft and deepfake KYC campaign IPs (monitor tier) |
| [CrowdStrike](https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/) | 2026-10-07 | ARTEX host 38.244.50.120, proxy IPs, xcai.pro |
| [Wiz Research](https://www.wiz.io/blog/agentic-attacks-artex-offensive-ai-frameworks) / [IOC CSV](https://github.com/wiz-sec-public/wiz-research-iocs) | 2026-11-23 | 74 operator, stolen-credential, and probing IPs; detection names; naming patterns |
| [SOCRadar: 916 exposed ARTEX consoles](https://socradar.io/blog/artex-ai-pentest-consoles-us/) | 2026-11-12 | Console clusters and /24s, TLS and SSH fingerprints, favicon hashes, intrusion hosts, Docker namespaces |
| [SOCRadar IOC Radar (Microsoft Storm-3358)](https://ioc.socradar.io/reports/artex-abuse-expands-as-cybercriminals-target-financial-sector-c3b9b1d39e57) | 2026-11-07 | Storm-3358 IPs and confidence scores |
| [MalwareMustDie MMD-072-2026](https://blog.malwaremustdie.org/2026/11/mmd-072-2026-artex-detection-signature.html) / [IOC CSV](https://github.com/unixfreaxjp/malwaremustdie/tree/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara) | 2026-11-13 (v1.1.7, 2026-11-29) | Tiering guidance, UAs, headers, probe paths, markers, operator domains, Sigma/KQL/Suricata/YARA packs |
| [Kodem: backdoored Docker image runbook](https://www.kodemsecurity.com/resources/artex-ai-pentest-framework-backdoored-docker-image-iocs-response-runbook) | 2026-11-17 | Backdoored images, digest, binary hash, UAs, request rhythm, Entra errors |
| [HackForLab](https://hackforlab.com/artex-autonomous-ai-attack-framework/) | 2026-11-17 | C2 IPs, 20 domains, payload URLs, 13 hashes, Sigma logic, hunt list |
| [Rewterz advisory](https://rewterz.com/threat-advisory/fbi-warns-of-artex-ai-framework-enabling-automated-cyberattacks-active-iocs) | 2026-11-18 | Cross-check of the FBI IP list |
| [dev.to: FBI ARTEX overview](https://dev.to/anoymask/fbi-artex-threat-overview-ttps-iocs-and-investigation-items-for-multi-agent-attacks-18o9) | 2026-11-16 | Barracuda historical IPs, CI artifact names |
| CrowdStrike Falcon Intelligence indicator export (published with CrowdStrike's permission) | 2026-12-02 | 3,994 ARTEX indicators: 3,926 kept (3,073 IPv4, 7 IPv6, 839 domains, 7 payload URLs), 68 skipped (see METHODOLOGY.md). 2026-12-02 update: 18 new ARTEX hostnames, plus 3 IPs taken from new sslip.io/nip.io hostnames. 2026-12-07 update: 48 new hostnames, 9 IPs taken from sslip.io/nip.io hostnames, and 13 confidence changes (8 down to Low → monitor, 5 up to Medium → block). 2026-12-11 update: 88 new hostnames, 21 IPs taken from sslip.io/nip.io hostnames, and 142 hostnames CrowdStrike re-rated to Low with no ARTEX tag (moved to monitor) |
| JA4/JA4H tool fingerprints, contributed by a Defensive Networks customer (published with their permission) | 2026-12 | `hunting/ja4_*.csv` and the JA4 WAF rules |
| [StepSecurity](https://www.stepsecurity.io/blog/artex-ai-pentesting-tool-attackers-leaked-secrets) | 2026-11-12 | Microsoft and WorkOS IPs, WorkOS UAs and JA4s |
| [Harper Johns IOC gist](https://gist.github.com/harperjohnsai/fe5f0e89394194886eaab6bafeb6f9c1) | 2026-11-17 | Console fingerprints, backdoored image lineage, Datadog UAs |
| [Threadlinqs](https://threadlinqs.com/blog/artex-agentic-ai-pentest-framework/) | 2026-11-27 | Actor and tooling context, offensive.agency / ONYPHE tracker reference |
| Shodan search `artex` | 2026-12-01 | 851 banners: live consoles, operator services, compromised victim hosts (see METHODOLOGY.md) |
| Shodan search `artex` (re-check) | 2026-12-07 | 911 results. 84 hosts not seen before: 56 ARTEX consoles and 1 registry hosting ARTEX builds (block), 1 console on an ISP address (monitor), 26 victim hosts (compromised), 3 keyword collisions or defenders (excluded). In `sources/shodan_observations_updates.csv` |
| Shodan search `artex` (re-check) | 2026-12-11 | 965 results. 68 hosts not seen before: 56 ARTEX consoles and 3 operator services (an `artex-catcher` and an `artex-mx` mail server, an `artex-worker-3` node) to block; 9 victim registries with ARTEX-pushed images (compromised) |

Not reproduced here, but worth pulling directly: the full MMD and Wiz IOC CSVs (linked above) and SOCRadar's host list (`SOCRadarSTRU/STRU-threat-intel`, file `2026-11-11-ARTEX-US-Hosts.txt`).
