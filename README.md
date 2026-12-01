# ARTEX IOC Feed

Block and detect **ARTEX**, the open-source AI "autonomous pentest" framework that criminal and state-aligned groups now use to break into companies (FBI FLASH-20261113-001). This repo turns every public ARTEX indicator, plus our own internet scan, into files you can load straight into the security tools you already have.

Maintained by **Defensive Networks**. Last update: **2026-12-01**.

## Start here: pick your tool

| You have | Open | Start with this file | Time |
|---|---|---|---|
| **Cloudflare** (websites / WAF) | [`cloudflare/`](cloudflare/README.md) | `waf_ip_list_block.csv` + `waf_rules.md` | 5 min |
| **Cloudflare Zero Trust** (Gateway) | [`cloudflare/`](cloudflare/README.md) | `gateway_*.csv` | 5 min |
| **Firewall** (Palo Alto, Fortinet, Cisco, SonicWall, Sophos, Check Point, WatchGuard, pfSense, Windows, Linux) | [`firewall/`](firewall/README.md) | `ip_block_all.txt` | 10 min |
| **DNS filter** (Pi-hole, AdGuard, Windows DNS, BIND, Unbound, Umbrella) | [`dns/`](dns/README.md) | `domains_block.txt` | 5 min |
| **EDR** (CrowdStrike, Microsoft Defender, SentinelOne, Sophos, others) | [`edr/`](edr/README.md) | `crowdstrike_falcon_iocs.csv` / `defender_endpoint_indicators_*.csv` | 10 min |
| **SIEM** (Sentinel, Defender XDR, Splunk, CrowdStrike NG-SIEM, Elastic, QRadar) | [`siem/`](siem/README.md) | `kql/`, `splunk/`, `crowdstrike_ngsiem/`, `stix2_bundle.json` | 15 min |
| **Incident response / threat hunting** | [`hunting/`](hunting/README.md) | `README.md` | - |

Each folder has a README with click-by-click steps.

## What's in the feed

| Tier | Meaning | What to do | Count |
|---|---|---|---|
| **block** | ARTEX attack consoles, command-and-control, malware hosts, and attacker servers, confirmed by our scan or named by FBI, Microsoft, CrowdStrike, Wiz, and others | Block | 418 IPs, 40 domains, 8 URLs, 14 file hashes |
| **block_ranges** | /24 network ranges packed with ARTEX consoles | Block on WAF; review before blocking outbound | 19 ranges |
| **monitor** | Shared addresses: VPN exits, proxies, big-cloud IPs, Cloudflare WARP | Log or alert only. **Never block** | 55 IPs/ranges, 19 domains |
| **probed** | Victims: servers ARTEX broke into or tested (we found its leftover files on them) | Context only | 477 IPs |

Beyond IPs, domains, and hashes, the repo also covers ARTEX tool user-agents, webshell headers, probe URLs, TLS (JA4) fingerprints, backdoored Docker images, and the files and accounts ARTEX leaves behind. Those are in the WAF rules, SIEM queries, Sigma rules, and [`hunting/`](hunting/README.md).

## Five rules before you block

1. **Your own pentesters may use ARTEX.** Ask your vendor and allowlist their IPs first.
2. **Never block the `monitor` lists.** They include Cloudflare WARP and VPN addresses shared by normal users.
3. **Refresh monthly at least.** Attackers rent cheap cloud servers and move. Every list is replaced on each update.
4. **Blocking IPs isn't enough.** Turn on the WAF signature rules and the EDR hash blocks too. They catch ARTEX from addresses nobody has listed yet.
5. **An outbound hit is an incident.** It means something inside your network talked to ARTEX. Start with [`hunting/README.md`](hunting/README.md).

## Repository layout

```
cloudflare/   WAF IP lists, WAF rules, Zero Trust lists, step-by-step guide
firewall/     IP / domain / URL block lists, vendor steps, Windows + Linux scripts, Check Point CSV
dns/          domain block lists for Pi-hole, AdGuard, BIND/RPZ, Unbound, Windows DNS, hosts file
edr/          CrowdStrike Falcon, Defender for Endpoint, generic EDR CSV, hashes, container images
siem/         STIX 2.1, Sentinel import files, KQL, Splunk, CrowdStrike NG-SIEM, Sigma rules
hunting/      host / log / identity indicators, JA4 fingerprints, incident checklist material
data/         full dataset: every indicator + all 851 Shodan results with /24 and ASN
docs/         how the data was collected (METHODOLOGY.md) and every source (SOURCES.md)
scripts/      build.py (regenerates everything), push_to_cloudflare.py (API automation)
sources/      raw inputs the build uses
```

## Automating Cloudflare

```bash
export CLOUDFLARE_API_TOKEN=...   # Account Filter Lists:Edit (+ Zone WAF:Edit, Zero Trust:Edit)
python3 scripts/push_to_cloudflare.py waf-list --account-id <ACCOUNT_ID> --tiers block,block_ranges --list-name artex_ioc_block
python3 scripts/push_to_cloudflare.py waf-rule --zone-id <ZONE_ID> --list-name artex_ioc_block        # add --combine on Free plans
python3 scripts/push_to_cloudflare.py gateway  --account-id <ACCOUNT_ID> --create-policies
```

Add `--dry-run` to preview. Optional rules need `--include-optional` plus `--enterprise` and/or `--bot-management`. `examples/github-actions-sync.yml` runs the sync on a schedule.

## Other ARTEX feeds worth pulling

| Feed | Why |
|---|---|
| offensive.agency ARTEX tracker (ONYPHE data, CC BY 4.0; cited in the [Threadlinqs report](https://threadlinqs.com/blog/artex-agentic-ai-pentest-framework/)) | Live list of exposed ARTEX consoles, about 4,000 IPs per week. The license allows redistribution with credit |
| [MalwareMustDie MMD-072 pack](https://github.com/unixfreaxjp/malwaremustdie/tree/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara) | Tiered IOC CSV plus STIX, Sigma, KQL, Suricata, Snort, YARA, and osquery |
| [Wiz research IOCs](https://github.com/wiz-sec-public/wiz-research-iocs) | `agentic_attacks_in_the_wild_iocs.csv` |
| SOCRadar `SOCRadarSTRU/STRU-threat-intel` | 916 verified U.S. ARTEX consoles |
| Microsoft Defender TI, CrowdStrike Falcon Intelligence, Google TI | Actor-tagged indicators (Storm-3358, Storm-0940, VAPOR PANDA, UNC7228) for subscribers |

## Rebuilding (maintainers)

```bash
python3 scripts/build.py   # regenerates every folder from sources/ and fails on any bad or unsafe indicator
```

The build refuses to put Cloudflare or Imperva edge addresses, private addresses, or anything in `sources/exclusions.csv` into a block list.

## License and disclaimer

**Defensive Networks customers only.** Use it to protect your own environment. Don't republish or share it (see [`LICENSE`](LICENSE)). Some indicators are derived from licensed CrowdStrike threat intelligence and remain under CrowdStrike's terms.

Provided as-is, with no warranty. Indicators come from public reporting, licensed threat intelligence, and internet scan data. They can go stale or be reassigned. Validate against your own logs before blocking.
