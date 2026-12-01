# SIEM / threat intelligence

Two ways to use this folder:

1. **Import the indicators** so your SIEM's built-in threat-intel matching alerts on them.
2. **Run the ready-made hunting queries** to search the last 30 days right now. The lists are built into the queries, so no import is needed.

| File / folder | For |
|---|---|
| `stix2_bundle.json` | Any platform that takes STIX 2.1: MISP, OpenCTI, ThreatConnect, Anomali, Recorded Future, Google SecOps, Elastic |
| `indicators_all.csv` | Flat list for anything else (QRadar reference sets, Elastic, LogRhythm, Rapid7) |
| `sentinel/` | Microsoft Sentinel threat-intel import files |
| `kql/` | Hunting queries for Microsoft Sentinel and Defender XDR |
| `splunk/` | Splunk lookup tables and searches |
| `crowdstrike_ngsiem/` | CrowdStrike Falcon Next-Gen SIEM lookup files and queries |
| `sigma/` | Sigma detection rules, convertible to any SIEM |

Every indicator carries a `tier`:

| Tier | Meaning |
|---|---|
| `block` | High confidence. Alert |
| `block_ranges` | Range of a hosting network full of ARTEX consoles. Alert |
| `monitor` | Shared or VPN address. Use as context, don't page anyone on it alone |

## Microsoft Sentinel

**Import the indicators:**
1. Go to **Sentinel > Threat management > Threat intelligence > Import > Import using a file**.
2. Choose **JSON (STIX 2.1)**, select `sentinel/sentinel_indicators_stix.json`, set Source to `ARTEX IOC (Defensive Networks)`, and click **Import**. This file includes the file hashes.
3. Alternative for network indicators only: choose **CSV** and select `sentinel/sentinel_indicators_network.csv`.
4. Turn on the built-in **TI map** analytics rules: TI map IP entity to SigninLogs, CommonSecurityLog, and DnsEvents; and TI map Domain entity to DnsEvents. They alert on any match automatically.

**Hunt now:** open **Logs**, paste `kql/sentinel_hunting.kql`, highlight one query, and click **Run**.

## Microsoft Defender XDR (Advanced Hunting)

Go to **security.microsoft.com > Hunting > Advanced hunting**. Paste `kql/defender_xdr_hunting.kql` and run one query at a time. Any query can be saved as a **custom detection rule** to run every hour. For blocking, see `../edr/README.md`.

## Splunk

1. Go to **Settings > Lookups > Lookup table files > New** and upload the three CSVs in `splunk/`.
2. Go to **Settings > Lookups > Lookup definitions > New**. Create:
   - `artex_ip_lookup`: Advanced options, match type `CIDR(indicator)`
   - `artex_domain_lookup`: match type `WILDCARD(indicator)`
   - `artex_hash_lookup`
3. Open `splunk/artex_searches.spl` and run each search. Save the ones that fit as alerts.
4. Splunk Enterprise Security users: import `indicators_all.csv` or `stix2_bundle.json` under **Configure > Threat Intelligence Management** instead.

## CrowdStrike Falcon Next-Gen SIEM

1. Go to **Next-Gen SIEM > Log management > Lookup files > Import** and upload the four CSVs in `crowdstrike_ngsiem/`.
2. Open **Advanced event search**, paste one query from `crowdstrike_ngsiem/artex_queries.cql`, and set the time range to 30 days.
3. Save the useful ones as **correlation rules** (Next-Gen SIEM > Rules).

## Elastic Security

**Security > Rules > Create new rule > Indicator match.** Upload `indicators_all.csv` to an index with **Machine Learning > Data Visualizer > Upload file**, then map `indicator` to `source.ip`, `destination.ip`, `dns.question.name`, or `file.hash.sha256`. Or import `stix2_bundle.json` through the Threat Intel integration.

## IBM QRadar

**Admin > Reference Set Management**. Create the sets `ARTEX_IPs`, `ARTEX_Domains`, and `ARTEX_Hashes`, then import the matching column of `indicators_all.csv` (or the text files in `../firewall` and `../edr`). Reference the sets in custom rules.

## Sigma rules

`sigma/` holds six rules: ARTEX user-agents, probe URLs, probe-account creation, working-folder creation, a backdoored-console shell, and server callbacks to request-bin services. Convert them for your SIEM with [sigconverter.io](https://sigconverter.io), or install `pip install sigma-cli` and run `sigma convert -t splunk sigma/` (other targets: `kusto`, `lucene`, `esql`, `qradar`, and more).
