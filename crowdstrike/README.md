# CrowdStrike Falcon

| File | For |
|---|---|
| `falcon_iocs.csv` + `falcon_import.ps1` | **Falcon Insight / Prevent:** custom IOCs (IOC Management) |
| `ngsiem/` | **Falcon Next-Gen SIEM:** lookup files and ready-made hunting queries |
| `../edr/container_images.csv` | **Falcon Cloud Security:** backdoored ARTEX Docker images and digests to block |

## 1. Falcon custom IOCs (blocks ARTEX malware, alerts on ARTEX network activity)

**Script (recommended; safe to re-run after every update):**
1. In Falcon, open **Support and resources > API clients and keys > Add new API client**. Give it scope **IOC Management: Read + Write**.
2. On a PC with PowerShell 7, run:
   ```powershell
   Install-Module -Name PSFalcon -Scope CurrentUser
   Request-FalconToken -ClientId <id> -ClientSecret <secret>    # add -Cloud us-2 / eu-1 / us-gov-1 if needed
   .\falcon_import.ps1                                          # add -WhatIf to preview
   ```
3. Check the result in **Endpoint security > IOC management**, filtered by tag `ARTEX`.

**Console upload instead:** open **Endpoint security > IOC management > Add indicators > Upload**. Download Falcon's template from that dialog and copy in the columns from `falcon_iocs.csv`.

**How each indicator is set:**

| Indicator | Action |
|---|---|
| SHA256 | `prevent` (execution blocked, detection raised) |
| MD5 | `detect` |
| ARTEX IPs and domains | `detect`, severity High |
| Monitor-tier IPs and domains | `no_action` (searchable in Event Search and dashboards, no alerts) |

Falcon can't block network IOCs or accept CIDR ranges. Block those at **Cloudflare** (`../cloudflare`) or your SASE / firewall (`../zscaler`, `../cato`, `../netskope`, `../firewall`).

## 2. Falcon Next-Gen SIEM (hunt the last 30+ days, then alert)

1. Open **Next-Gen SIEM > Log management > Lookup files > Import** and upload the four CSVs in `ngsiem/`:

   | File | Contents |
   |---|---|
   | `artex_ioc_ips.csv` | Single IPs |
   | `artex_ioc_cidrs.csv` | Ranges |
   | `artex_ioc_domains.csv` | Domains, including `*.` wildcards |
   | `artex_ioc_hashes.csv` | File hashes |

2. Open **Advanced event search**. Paste **one** query at a time from `ngsiem/artex_queries.cql` and set the time range to 30 days. The six queries cover:
   1. Endpoint connections to ARTEX IPs
   2. Connections into ARTEX ranges
   3. DNS lookups of ARTEX domains
   4. Malware hashes executed
   5. ARTEX probe markers in command lines
   6. Third-party firewall and proxy logs touching ARTEX IPs
3. Save the useful ones as **correlation rules** (Next-Gen SIEM > Rules) so they alert going forward.

Because the queries use lookup files, re-importing updated CSVs updates every saved rule at once.

## 3. Falcon Cloud Security (containers)

Add the images and digests in `../edr/container_images.csv` to your image assessment policy as **Block**. They are `tomicdd/artex`, `congdonglinux/artex`, and the manifest, index, and layer digests. Treat any running ARTEX container you didn't approve as an incident.

## 4. Falcon Intelligence subscribers

Search **Intelligence > Actors / Indicators** for ARTEX and the actors that use it: VAPOR PANDA, Storm-0940, and Storm-3358. CrowdStrike-published indicators update there automatically. This repo includes a snapshot of the Falcon Intelligence ARTEX indicators (2026-12-02), plus Shodan-confirmed consoles and other vendors' indicators on top.
