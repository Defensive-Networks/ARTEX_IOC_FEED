# Methodology

## Internet scan collection (2026-12-01)

- Query: `artex` (keyword search across all banners) in internet-wide scan data. The search reported **853** results.
- The result set was split by network prefix (recursive halving where needed) until every slice could be read in full.
- **851** banners were retrieved (820 unique IPs). The remaining 2 dropped out of the index while the collection ran.
- TLS certificate common names were collected for part of the set only. Hostnames, redirects, and banners are complete.

## Triage

Every banner was classified by hand-reviewed rules (`sources/scan_observations.csv`, column `class`):

| Class | Tier | Hosts | Rule |
|---|---|---|---|
| `artex-console` | block | 308 | Basic-auth realm containing ARTEX; `X-Artex-*` response headers; `Server: artex*`; ARTEX page title; redirect to an `artex*` hostname |
| `artex-operator-service` | block | 7 | ARTEX C2 listener, OAST callback server, proxy pool, Squid `artex-proxy`, `artex-ftp`, `artex-rcpt-relay` SMTP, `X-Listener: artex-i*`, Cline agent instances named `*-artex` |
| `artex-image-registry` | block | 3 | Docker registries hosting ARTEX builds or related tooling (`ruoji6/artex`, `mianhuatang11/artex`, `artex-runtime`, `artex-ui`, `autumn27/scopesentry`) |
| `artex-console` (residential) | monitor | 4 | Same evidence, but on consumer or business broadband addresses |
| `victim-compromised-registry` | compromised | 471 | Open Docker registries whose catalogs contain images **pushed by ARTEX agents** (`artex-push-probe`, `artex-exploit-i<id>`, `artex-i<id>-escape`, `backdoor-persist`, ...) |
| `victim-compromised-service` | compromised | 6 | Elasticsearch, MQTT, LocalAI, and RDP hosts carrying ARTEX write-probe artifacts or ARTEX-created accounts |
| `defensive-header` | excluded | 11 | Enterprise gateways that return `X-ARTEX-Platform-Control: [ARTEX Platform Control Non-Target Defense]`, a header aimed at telling AI agents to stand down |
| `false-positive` | excluded | 10 | Keyword collisions: Artex Risk (Gallagher) behind an Imperva edge, ISP routers named "Artex", a Windows server named ARTEX, random strings, and an AWS-owned research load balancer |

### Key finding: 58% of the internet-scan "artex" hosts are victims, not attackers

455 of the 471 compromised registries are one unauthenticated Docker registry answering on every IP of two CloudRadium /24s (23.225.230.0/24 and 23.225.236.0/24) plus 162.209.166.178 to .182. The registry's own repositories (`admin`, `api`, `apk_admin`, `bitpie`, ...) sit next to images that several different ARTEX tasks pushed (`artex-exploit-i137302`, `artex-i127739`, `artex-i135597-escape`, `backdoor-persist`). These hosts show **where ARTEX has been**, not where it attacks from. They are kept out of the block tiers and published separately as `firewall/ip_compromised_victims.txt` and `cloudflare/waf_ip_list_compromised.csv`. **Treat them as compromised and high risk:** an operator that pushed `backdoor-persist` images may control them, so any connection to or from them deserves an alert.

## Threat-intel merge

`sources/intel_iocs.csv` holds every indicator from the sources in `SOURCES.md`, re-tiered for blocking:

- **block**: attacker-operated servers (ARTEX hosts, C2, payload servers, VPS used directly for intrusion or spraying).
- **block_ranges**: /24s densely populated with ARTEX consoles (SOCRadar clusters C1 to C3, plus the certificate- and SSH-key-bound fleets). SOCRadar itself recommends investigating these rather than blocking. They are a separate tier so each customer can choose.
- **monitor**: proxies, VPN exits, residential and big-cloud addresses, and Cloudflare WARP egress. MMD and the FBI both advise against auto-blocking these.

Where our scan triage and the reporting agree, the stronger tier wins. For example, 180.178.56.10 appears in Barracuda's historical list and is a live ARTEX console in the scan data, so it is in `block`.

## Partner threat-intelligence merge

Indicators from our commercial threat-intelligence partner are kept in `sources/partner_intel_iocs.csv`. Only the indicator, its tier, the partner's confidence rating and a short note are published; the partner's report titles and other metadata are not.

- **block:** tagged ARTEX with confidence High or Medium, or unscored but tied to a finished report or named actor (VAPOR PANDA). It also includes payload URLs whose path is ARTEX tooling (`/artex_src/`, `/ARTEX-Friend/`, `/ARTEX/skills/`, `artex_*.py`).
- **monitor:** tagged ARTEX with Low confidence, and untagged Low-confidence `artex*` hostnames.
- **skipped (68):** rows that only match "artex" inside another word or another threat. These are SEO-spam lures for "Artex ELT manual" and "clear**text**", Salty2fa and SolarMarker phishing pages, QakBot/Locky DGAs, CobaltStrike on `secure.artex.lc`, and MailU domains spoofing Baykar. Two credential indicators were also skipped and are never published. The list is in `sources/partner_intel_out_of_scope.csv`.
- IPs embedded in block-tier `sslip.io`/`nip.io` hostnames (for example `artex.1-2-3-4.sslip.io`) are added to `sources/intel_iocs.csv` as derived indicators.

The partner re-rates indicators often, so a hostname can move between `block` and `monitor` from one update to the next. The build guards below apply to these indicators too.

## Enrichment

- **/24 and ASN:** every IP's /24 was looked up in RIPEstat (`network-info`) on 2026-12-01 to get the announced BGP prefix and origin ASN, with AS names from `as-overview` where they resolved. Partner-only IPs in /24s we hadn't seen before don't have ASN data yet (blank `asn` in `data/iocs.csv`). 91.92.240.238 and 178.16.54.0/24 (FBI-listed Storm-3358 servers) were **not announced in BGP** at lookup time.
- **Density ranges:** any /24 holding 5 or more live ARTEX consoles in this pull was promoted to `block_ranges`. That covers 82.158.192.0/24 (18 consoles), 45.197.4.0/24 (8), and 180.178.58.0/24 (5). The 2026-12-18 re-check added 185.202.103.0/24 (44 consoles in one pull), and counting every re-check since 2026-12-01 added 182.16.98.0/24 (13), 182.16.14.0/24 (5), 23.153.36.0/24 (5), 23.225.199.0/24 (5), and 186.244.247.0/24 (5). `data/slash24_summary.csv` lists every /24 so you can choose a different threshold.

## Build guards

`scripts/build.py` refuses to build if a block-tier entry:

- overlaps Cloudflare (including WARP) or Imperva edge ranges,
- is a non-global address,
- matches anything in `sources/exclusions.csv`,
- or is malformed.
