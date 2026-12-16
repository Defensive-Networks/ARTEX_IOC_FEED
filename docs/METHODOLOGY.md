# Methodology

## Shodan collection (2026-12-01)

- Query: `artex` (keyword search across all banners). Shodan reported **853** results.
- Shodan's web view stops after 2 pages per query, so the result set was split by `net:` prefix (recursive halving down to /28 where needed) until every slice held 20 or fewer results. Then both pages of every slice were read.
- The slice totals added up to exactly 853. **851** banners were retrieved (820 unique IPs). The remaining 2 dropped out of the index while the crawl ran.
- A follow-up pass to collect TLS certificate common names was stopped partway when Shodan began serving a bot challenge. Certificate CNs are therefore only partial; hostnames, redirects, and banners are complete.

## Triage

Every banner was classified by hand-reviewed rules (`sources/shodan_observations.csv`, column `class`):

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

### Key finding: 58% of the Shodan "artex" hosts are victims, not attackers

455 of the 471 compromised registries are one unauthenticated Docker registry answering on every IP of two CloudRadium /24s (23.225.230.0/24 and 23.225.236.0/24) plus 162.209.166.178 to .182. The registry's own repositories (`admin`, `api`, `apk_admin`, `bitpie`, ...) sit next to images that several different ARTEX tasks pushed (`artex-exploit-i137302`, `artex-i127739`, `artex-i135597-escape`, `backdoor-persist`). These hosts show **where ARTEX has been**, not where it attacks from. They are kept out of the block tiers and published separately as `firewall/ip_compromised_victims.txt` and `cloudflare/waf_ip_list_compromised.csv`. **Treat them as compromised and high risk:** an operator that pushed `backdoor-persist` images may control them, so any connection to or from them deserves an alert.

## Threat-intel merge

`sources/intel_iocs.csv` holds every indicator from the sources in `SOURCES.md`, re-tiered for blocking:

- **block**: attacker-operated servers (ARTEX hosts, C2, payload servers, VPS used directly for intrusion or spraying).
- **block_ranges**: /24s densely populated with ARTEX consoles (SOCRadar clusters C1 to C3, plus the certificate- and SSH-key-bound fleets). SOCRadar itself recommends investigating these rather than blocking. They are a separate tier so each customer can choose.
- **monitor**: proxies, VPN exits, residential and big-cloud addresses, and Cloudflare WARP egress. MMD and the FBI both advise against auto-blocking these.

Where Shodan and the reporting agree, the stronger tier wins. For example, 180.178.56.10 appears in Barracuda's historical list and is a live ARTEX console on Shodan, so it is in `block`.

## CrowdStrike Falcon Intelligence merge

`scripts/import_crowdstrike.py` turns a Falcon Intelligence indicator export into `sources/crowdstrike_iocs.csv`. The raw export isn't committed, because it carries CrowdStrike report titles and other metadata.

- **block:** ARTEX-tagged with Malicious Confidence High or Medium, or unscored but tied to a finished report or named actor (VAPOR PANDA). It also includes payload URLs whose path is ARTEX tooling (`/artex_src/`, `/ARTEX-Friend/`, `artex_*.py`).
- **monitor:** ARTEX-tagged with Low confidence, and untagged Low-confidence `artex*` hostnames.
- **skipped (68):** rows that only match "artex" inside another word or another threat. These are SEO-spam lures for "Artex ELT manual" and "clear**text**", Salty2fa and SolarMarker phishing pages, QakBot/Locky DGAs, CobaltStrike on `secure.artex.lc`, and MailU domains spoofing Baykar. Two credential indicators were also skipped and are never published. The list is in `sources/crowdstrike_out_of_scope.csv`.

The build guards below apply to these indicators too. 523 of the CrowdStrike IPs fall inside our `block_ranges` /24s, and 45 were already in the feed.

## Automated sync (from 2026-12-15)

Every 6 hours a GitHub Actions workflow repeats the CrowdStrike and Shodan steps through their APIs:

- **CrowdStrike:** `scripts/crowdstrike_api.py` fetches every ARTEX-tagged indicator plus every indicator matching "artex" (the same search as the Falcon UI) and feeds them to `import_crowdstrike.py` with the tiering above. Because the pull is complete, an indicator CrowdStrike no longer rates as ARTEX is removed; the import refuses to remove more than 5% at once. IPs embedded in block-tier `sslip.io`/`nip.io` hostnames are added to `sources/intel_iocs.csv`.
- **Shodan:** `scripts/shodan_api.py` lists every IP matching `artex` (facet counts, no query credits), looks up the ones not triaged before, and adds only hosts with clear evidence: ARTEX console headers, realm, title or product tag (block); ARTEX mail, worker, OAST or listener services (block); registries or services carrying ARTEX write-probes (compromised); defenders and Imperva edges (excluded). Everything else is left out and listed in the pull request for review.
- Nothing is published until a maintainer merges the pull request.

## Enrichment

- **/24 and ASN:** every IP's /24 was looked up in RIPEstat (`network-info`) on 2026-12-01 to get the announced BGP prefix and origin ASN, with AS names from `as-overview` where they resolved. CrowdStrike-only IPs in /24s we hadn't seen before don't have ASN data yet (blank `asn` in `data/iocs.csv`). 91.92.240.238 and 178.16.54.0/24 (FBI-listed Storm-3358 servers) were **not announced in BGP** at lookup time.
- **Density ranges:** any /24 holding 5 or more live ARTEX consoles in this pull was promoted to `block_ranges`. That covers 82.158.192.0/24 (18 consoles), 45.197.4.0/24 (8), and 180.178.58.0/24 (5). `data/slash24_summary.csv` lists every /24 so you can choose a different threshold.

## Build guards

`scripts/build.py` refuses to build if a block-tier entry:

- overlaps Cloudflare (including WARP) or Imperva edge ranges,
- is a non-global address,
- matches anything in `sources/exclusions.csv`,
- or is malformed.
