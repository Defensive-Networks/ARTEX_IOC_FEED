# EDR / XDR custom IOCs

| File | For |
|---|---|
| `crowdstrike_falcon_iocs.csv` + `crowdstrike_falcon_import.ps1` | CrowdStrike Falcon (IOC Management) |
| `defender_endpoint_indicators_1.csv`, `_2.csv` | Microsoft Defender for Endpoint (500 indicators per file is Microsoft's limit) |
| `generic_edr_iocs.csv` | SentinelOne, Sophos, Trend Micro, Bitdefender, Cortex XDR, Carbon Black, and others |
| `hashes_sha256.txt`, `hashes_md5.txt` | Any product that takes a plain hash list |
| `container_images.csv` | Container security (Falcon Cloud Security, Defender for Containers, Wiz, Prisma). Backdoored ARTEX Docker images and digests |

**What gets blocked:**

| Indicator | Treatment |
|---|---|
| Malware files (SHA256) | Blocked and quarantined |
| ARTEX IPs, domains, and URLs | Blocked, or alerted on where the EDR can't block network traffic |
| "Monitor" IPs and domains | Logged only |

IP ranges (CIDRs) are left out because Falcon and Defender don't accept them. Put the ranges on your firewall instead (`../firewall`).

## CrowdStrike Falcon

**Option A: script (recommended, re-runnable)**
1. In Falcon, open **Support and resources > API clients and keys > Add new API client**. Give it scope **IOC Management: Read + Write**.
2. On a Windows PC with PowerShell 7, run:
   ```powershell
   Install-Module -Name PSFalcon -Scope CurrentUser
   Request-FalconToken -ClientId <id> -ClientSecret <secret>    # add -Cloud eu-1 / us-2 if needed
   .\crowdstrike_falcon_import.ps1
   ```
3. Check the result in **Endpoint security > IOC management**, filtered by tag `ARTEX`.

The script skips IOCs that already exist, so it's safe to run again after each update.

**Option B: console upload**
Open **Endpoint security > IOC management > Add indicators > Upload**. Download Falcon's CSV template from that dialog and paste in the columns from `crowdstrike_falcon_iocs.csv`. The fields are type, value, action, severity, platforms, and description.

**How each indicator is set:**

| Indicator | Action |
|---|---|
| SHA256 | `prevent` (blocks execution) |
| MD5 | `detect` |
| IPs and domains | `detect` (Falcon can't block network IOCs) |
| Monitor-tier IPs and domains | `no_action` (searchable, no alerts) |

## Microsoft Defender for Endpoint

1. Go to **security.microsoft.com > Settings > Endpoints > Indicators**.
2. Click **Import** and choose `defender_endpoint_indicators_1.csv`. Repeat for `_2.csv`.
3. Make sure **Settings > Endpoints > Advanced features > Custom network indicators** is **On**. Otherwise IP, URL, and domain blocking does nothing.

**How each indicator is set:**

| Indicator | Action |
|---|---|
| Files | Block and remediate |
| IPs, domains, and URLs | Block |
| Monitor tier | Audit |

IP indicators expire after 90 days because hosting IPs get reused. Re-import a fresh copy monthly.

## SentinelOne

Go to **Sentinels > Blocklist > Add New**, or **Threat intelligence > IOCs > Upload** on Singularity Data Lake.
- Add the SHA256 values from `hashes_sha256.txt` to the blocklist (OS: all).
- Network IOCs: upload `generic_edr_iocs.csv`, or `../siem/stix2_bundle.json` if your console takes STIX.

## Sophos Central

Go to **Threat Protection > Settings > Blocked Items > Add**. Paste the SHA256 values from `hashes_sha256.txt`. For IPs and domains, use your Sophos Firewall (`../firewall`) or Sophos DNS Protection (`../dns`).

## Anything else

Most EDR and XDR tools import either a plain hash list (`hashes_sha256.txt`) or a CSV. Use `generic_edr_iocs.csv`, and map its `type` and `value` columns to your product's columns.
