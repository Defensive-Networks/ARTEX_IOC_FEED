# EDR / XDR custom IOCs

> **CrowdStrike Falcon:** use [`../crowdstrike/`](../crowdstrike/README.md). It has a ready-to-run import script.

This folder covers the other EDR products, plus shared files:

| File | For |
|---|---|
| `defender_endpoint_indicators_*.csv` | Microsoft Defender for Endpoint (Microsoft allows 500 indicators per file, so there are several files) |
| `generic_edr_iocs.csv` | Sophos, SentinelOne, Trend Micro, Bitdefender, Cortex XDR, Carbon Black, and others |
| `hashes_sha256.txt`, `hashes_md5.txt` | Any product that takes a plain hash list |
| `container_images.csv` | Container security (Falcon Cloud Security first, then Defender for Containers, Wiz, Prisma): backdoored ARTEX Docker images and digests |

**What gets blocked:**

| Indicator | Treatment |
|---|---|
| Malware files (SHA256) | Blocked and quarantined |
| ARTEX IPs, domains, and URLs | Blocked, or alerted on where the EDR can't block network traffic |
| "Monitor" IPs and domains | Logged only |

IP ranges (CIDRs) aren't accepted by most EDRs. Block those at Cloudflare, Zscaler, Cato, Netskope, or your firewall.

## Microsoft Defender for Endpoint

1. Go to **security.microsoft.com > Settings > Endpoints > Indicators**.
2. Click **Import** and choose `defender_endpoint_indicators_1.csv`. Repeat for each numbered file.
3. Make sure **Settings > Endpoints > Advanced features > Custom network indicators** is **On**. Otherwise IP, URL, and domain blocks do nothing.

**How each indicator is set:**

| Indicator | Action |
|---|---|
| Files | Block and remediate |
| IPs, domains, and URLs | Block |
| Monitor tier | Audit |

IP indicators expire after 90 days because hosting IPs get reused. Re-import monthly.

## Sophos Central

Go to **Threat Protection > Settings > Blocked Items > Add** and paste the SHA256 values from `hashes_sha256.txt`. For IPs and domains, use a Sophos Firewall third-party threat feed (`../firewall`) or Sophos DNS Protection (`../dns`).

## SentinelOne

Go to **Sentinels > Blocklist > Add New** and add the SHA256 values from `hashes_sha256.txt` (OS: all). For network IOCs, upload `generic_edr_iocs.csv` under **Threat intelligence > IOCs**, or `../siem/stix2_bundle.json` if your console takes STIX.

## Anything else

Import `hashes_sha256.txt`, or map the `type` and `value` columns of `generic_edr_iocs.csv` to your product's columns.
