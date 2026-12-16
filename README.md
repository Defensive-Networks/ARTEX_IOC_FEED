# ARTEX IOC Feed

Block and detect **ARTEX**, the open-source AI "autonomous pentest" framework that criminal and state-aligned groups now use to break into companies (FBI FLASH-20261113-001). This repo turns CrowdStrike Falcon Intelligence's ARTEX indicators, every public ARTEX indicator, and our own internet scan into files you can load straight into the security tools you already have.

Maintained by **Defensive Networks**. Last update: **2026-12-16**.

## Start here: pick your tool

| You have | Open | Start with | Time |
|---|---|---|---|
| **CrowdStrike Falcon** (Insight / Prevent, Next-Gen SIEM, Cloud Security) | [`crowdstrike/`](crowdstrike/README.md) | `falcon_import.ps1`, `ngsiem/` | 10 min |
| **Cloudflare** (WAF, Zero Trust / Gateway) | [`cloudflare/`](cloudflare/README.md) | `waf_ip_list_block.csv`, `waf_rules.md`, `gateway_*.csv` | 5 min |
| **Zscaler** (ZIA) | [`zscaler/`](zscaler/README.md) | `zia_destination_ips.txt`, `zia_url_denylist.txt` | 10 min |
| **Cato Networks** | [`cato/`](cato/README.md) | `cato_ip_container.csv`, `cato_fqdn_container.csv` | 10 min |
| **Netskope** | [`netskope/`](netskope/README.md) | `netskope_url_list.txt`, `netskope_sha256.csv` | 10 min |
| **Microsoft** (Defender for Endpoint, Sentinel, Defender XDR) | [`edr/`](edr/README.md), [`siem/`](siem/README.md) | `defender_endpoint_indicators_*.csv`, `kql/` | 15 min |
| **Splunk** | [`siem/`](siem/README.md) | `splunk/` | 15 min |
| **Sophos, SentinelOne, other EDR** | [`edr/`](edr/README.md) | `hashes_sha256.txt`, `generic_edr_iocs.csv` | 10 min |
| **Other firewalls** (Sophos, Palo Alto, Fortinet, Check Point, Cisco, SonicWall, ...) | [`firewall/`](firewall/README.md) | `ip_block_all.txt` | 10 min |
| **DNS servers** (Windows DNS, Umbrella, Infoblox, BIND, ...) | [`dns/`](dns/README.md) | `domains_block.txt` | 5 min |
| **Other SIEM / TIP** (Elastic, QRadar, MISP, OpenCTI, ...) | [`siem/`](siem/README.md) | `stix2_bundle.json`, `indicators_all.csv`, `sigma/` | 15 min |
| **Incident response / threat hunting** | [`hunting/`](hunting/README.md) | `README.md` | - |

Each folder has a README with click-by-click steps.

## What's in the feed

| Tier | Meaning | What to do | Count |
|---|---|---|---|
| **block** | ARTEX attack consoles, command-and-control, malware hosts, and attacker servers, confirmed by our scan or named by CrowdStrike, the FBI, Microsoft, Wiz, and others | Block | 3,742 IPs, 944 domains, 15 URLs, 14 file hashes |
| **block_ranges** | /24 network ranges packed with ARTEX consoles | Block on WAF; review before blocking outbound | 19 ranges |
| **monitor** | Shared addresses (VPN exits, proxies, big-cloud IPs, Cloudflare WARP) and low-confidence ARTEX hostnames | Log or alert only. **Never block** | 56 IPs/ranges, 198 domains |
| **compromised** | **Victim hosts, high risk.** Third-party servers ARTEX broke into or backdoored (we found ARTEX-pushed images, accounts, or write-probes on them). They may now be attacker-controlled | Alert on any traffic to or from them. Block if you have no business need to reach them | 527 IPs |

Beyond IPs, domains, and hashes, the repo also covers ARTEX tool user-agents, webshell headers, probe URLs, TLS (JA4) fingerprints, backdoored Docker images, and the files and accounts ARTEX leaves behind. Those are in the WAF rules, SIEM queries, Sigma rules, and [`hunting/`](hunting/README.md).

## Five rules before you block

1. **Your own pentesters may use ARTEX.** Ask your vendor and allowlist their IPs first.
2. **Never block the `monitor` lists.** They include Cloudflare WARP and VPN addresses shared by normal users.
3. **Refresh monthly at least.** Attackers rent cheap cloud servers and move. Every list is replaced on each update.
4. **Blocking IPs isn't enough.** Turn on the WAF signature rules and the EDR hash blocks too. They catch ARTEX from addresses nobody has listed yet.
5. **An outbound hit is an incident.** It means something inside your network talked to ARTEX. Start with [`hunting/README.md`](hunting/README.md).

## Repository layout

```
crowdstrike/  Falcon custom IOCs + import script, Next-Gen SIEM lookups and queries
cloudflare/   WAF IP lists, WAF rules, Zero Trust lists, step-by-step guide
zscaler/      ZIA destination IP group, URL denylist / custom category, MD5 hashes
cato/         Cato IP and FQDN containers
netskope/     URL list, SHA256 / MD5 file-hash lists
edr/          Microsoft Defender for Endpoint, Sophos, SentinelOne, generic EDR CSV, hashes, container images
siem/         Microsoft Sentinel + Defender XDR (KQL), Splunk, STIX 2.1, Sigma, flat CSV for other SIEMs
firewall/     IP / domain / URL block lists, other firewall vendors, Windows + Linux scripts
dns/          domain block lists for Windows DNS, Umbrella, Infoblox/BIND (RPZ), Unbound, Pi-hole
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
| CrowdStrike Falcon Intelligence | Actor-tagged ARTEX indicators (VAPOR PANDA and others), updated automatically in Falcon |
| Zscaler ThreatLabz, Cato Managed Threat Intelligence, Netskope Threat Labs | Vendor-managed threat intelligence applied automatically on those platforms. Ask your account team about their ARTEX coverage |
| offensive.agency ARTEX tracker (ONYPHE data, CC BY 4.0; cited in the [Threadlinqs report](https://threadlinqs.com/blog/artex-agentic-ai-pentest-framework/)) | Live list of exposed ARTEX consoles, about 4,000 IPs per week. The license allows redistribution with credit |
| [MalwareMustDie MMD-072 pack](https://github.com/unixfreaxjp/malwaremustdie/tree/master/etc/artex-stix-osquery-sigma-kql-snort-suricata-yara) | Tiered IOC CSV plus STIX, Sigma, KQL, Suricata, Snort, YARA, and osquery |
| [Wiz research IOCs](https://github.com/wiz-sec-public/wiz-research-iocs) | `agentic_attacks_in_the_wild_iocs.csv` |
| SOCRadar `SOCRadarSTRU/STRU-threat-intel` | 916 verified U.S. ARTEX consoles |
| Microsoft Defender TI, Google TI | Storm-3358, Storm-0940, and UNC7228 indicator sets for subscribers |

## Rebuilding (maintainers)

```bash
python3 scripts/build.py   # regenerates every folder from sources/ and fails on any bad or unsafe indicator
```

### Automatic updates

`.github/workflows/sync-sources.yml` runs every 6 hours. It pulls ARTEX indicators from the CrowdStrike Falcon Intelligence API (`scripts/crowdstrike_api.py`) and new ARTEX hosts from the Shodan API (`scripts/shodan_api.py`), rebuilds and validates every feed, and opens one pull request for a maintainer to review and merge. Shodan hosts are only added on clear ARTEX evidence; anything else is listed in the pull request for review. It needs the repo secrets `FALCON_CLIENT_ID`, `FALCON_CLIENT_SECRET` (API client with Indicators (Falcon Intelligence): Read) and `SHODAN_API_KEY`.

The build refuses to put Cloudflare or Imperva edge addresses, private addresses, or anything in `sources/exclusions.csv` into a block list.

## Pulling files by URL

Every file can be fetched directly, so firewalls, SASE platforms, and scripts can refresh on a schedule:

```
https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/firewall/ip_block_all.txt
https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/firewall/domains_block.txt
https://raw.githubusercontent.com/Defensive-Networks/ARTEX_IOC_FEED/main/cloudflare/waf_ip_list_block.csv
```

Swap in the folder and file name of any other list.

## License

- **Indicator data, lists, rules, queries, and documentation:** [CC BY-NC 4.0](LICENSE-DATA.md). Free to use to protect your own organization, including at for-profit companies. Credit "Defensive Networks ARTEX IOC Feed". Don't sell it or include it in a paid feed, product, or service without written permission.
- **Code** (`scripts/`, `examples/`, `.github/`): [MIT](LICENSE).
- Indicators from public reports are credited in [`docs/SOURCES.md`](docs/SOURCES.md). CrowdStrike Falcon Intelligence indicators are published with CrowdStrike's permission. The JA4 tool fingerprints were contributed by a Defensive Networks customer and are published with their permission.

## Disclaimer

**About the `compromised` tier:** these are victims, not attackers. We publish them so defenders can treat traffic to and from them as high risk. If you run one of these servers, assume an ARTEX operator reached it and start with [`hunting/README.md`](hunting/README.md).

Provided as-is, with no warranty. Indicators come from public reporting, licensed threat intelligence, and internet scan data. They can go stale or be reassigned. Validate against your own logs before blocking.
